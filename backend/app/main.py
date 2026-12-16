from datetime import datetime, timedelta, timezone
import secrets, uuid, json
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode
from cryptography.hazmat.primitives import serialization
from fastapi import FastAPI, Depends, HTTPException, Request, Form
from fastapi.responses import RedirectResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from sqlalchemy import select
from pydantic import BaseModel, EmailStr, Field
import jwt
from .config import settings
from .db import Base, engine, SessionLocal
from .models import User, OAuthClient, AuthorizationCode, RefreshSession, LoginSession
from .security import hash_password, verify_password, digest, random_token, pkce_ok, issue_token

app=FastAPI(title='NOVA Identity',version='0.1.0',description='Central OIDC identity provider for NOVA products')
app.add_middleware(CORSMiddleware,allow_origins=settings.cors_origins,allow_credentials=True,allow_methods=['GET','POST'],allow_headers=['Authorization','Content-Type','X-NOVA-Bootstrap-Token'])
def db_dep():
    db=SessionLocal()
    try: yield db
    finally: db.close()
def now(): return datetime.now(timezone.utc)
def fail(status:int, detail:str): raise HTTPException(status_code=status,detail=detail)
def current_user(request:Request,db:Session):
    raw=request.cookies.get('nova_session')
    if not raw: return None
    row=db.get(LoginSession,digest(raw))
    if not row or row.expires_at.replace(tzinfo=timezone.utc)<now(): return None
    user=db.get(User,row.user_id)
    return user if user and user.active else None

def admin_guard(request:Request,db:Session):
    user=current_user(request,db)
    if not user or not user.email_verified or user.email not in settings.admins: fail(403,'NOVA Identity administrator access required')
    return user

def valid_redirect_uri(uri:str)->bool:
    try:
        parts=urlsplit(uri)
        if parts.username or parts.password or not parts.hostname: return False
        if parts.scheme=='https': return True
        return parts.scheme=='http' and parts.hostname in {'localhost','127.0.0.1','::1'}
    except ValueError:
        return False

class RegisterIn(BaseModel): email:EmailStr; password:str=Field(min_length=12,max_length=128); full_name:str=Field(default='',max_length=200)
class LoginIn(BaseModel): email:EmailStr; password:str
class ClientIn(BaseModel):
    client_id:str=Field(pattern=r"^[a-zA-Z0-9._-]{3,80}$")
    name:str
    description:str=''
    redirect_uris:list[str]
    allowed_scopes:list[str]=['openid','profile','email']
    confidential:bool=True
class UserStatusIn(BaseModel): active:bool

@app.get('/health')
def health(): return {'status':'ok','service':'nova-identity'}
@app.get('/.well-known/openid-configuration')
def discovery():
    base=settings.issuer.rstrip('/')
    return {'issuer':base,'authorization_endpoint':base+'/oauth/authorize','token_endpoint':base+'/oauth/token','userinfo_endpoint':base+'/oauth/userinfo','jwks_uri':base+'/.well-known/jwks.json','revocation_endpoint':base+'/oauth/revoke','response_types_supported':['code'],'subject_types_supported':['public'],'id_token_signing_alg_values_supported':['RS256'],'scopes_supported':['openid','profile','email'],'token_endpoint_auth_methods_supported':['client_secret_post','none'],'grant_types_supported':['authorization_code','refresh_token'],'code_challenge_methods_supported':['S256'],'claims_supported':['sub','email','email_verified','name']}
@app.get('/.well-known/jwks.json')
def jwks():
    if not settings.jwt_public_key: fail(503,'JWT_PUBLIC_KEY is not configured')
    if settings.jwt_public_key.lstrip().startswith('{'):
        key=json.loads(settings.jwt_public_key)
    else:
        public_key=serialization.load_pem_public_key(settings.jwt_public_key.encode())
        key=json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(public_key))
    key.update({'kid':'nova-rsa-1','use':'sig','alg':'RS256'})
    return {'keys':[key]}
@app.post('/api/auth/register',status_code=201)
def register(body:RegisterIn,request:Request,db:Session=Depends(db_dep)):
    email=str(body.email).lower()
    if email in settings.admins and (not settings.admin_bootstrap_token or not secrets.compare_digest(request.headers.get('x-nova-bootstrap-token',''),settings.admin_bootstrap_token)):
        fail(403,'Administrator account creation requires the one-time bootstrap token')
    if db.scalar(select(User).where(User.email==email)): fail(409,'Email already registered')
    user=User(email=email,full_name=body.full_name,password_hash=hash_password(body.password),email_verified=(email in settings.admins))
    db.add(user);db.commit();return {'id':user.id,'email':user.email,'email_verified':user.email_verified,'message':'Account created. Email verification delivery must be configured before production.'}
@app.post('/api/auth/login')
def login(body:LoginIn,request:Request,db:Session=Depends(db_dep)):
    user=db.scalar(select(User).where(User.email==str(body.email).lower()))
    if not user or not user.active or not verify_password(body.password,user.password_hash): fail(401,'Invalid email or password')
    raw=random_token();db.add(LoginSession(token_hash=digest(raw),user_id=user.id,expires_at=now()+timedelta(hours=12)));db.commit()
    response=JSONResponse({'user':{'id':user.id,'email':user.email,'full_name':user.full_name}})
    response.set_cookie('nova_session',raw,httponly=True,secure=settings.secure_cookies,samesite='lax',max_age=43200,path='/')
    return response
@app.post('/api/auth/logout')
def logout(request:Request,db:Session=Depends(db_dep)):
    raw=request.cookies.get('nova_session')
    if raw:
        row=db.get(LoginSession,digest(raw))
        if row: db.delete(row);db.commit()
    response=JSONResponse({'success':True});response.delete_cookie('nova_session',path='/');return response
@app.get('/api/auth/me')
def me(request:Request,db:Session=Depends(db_dep)):
    user=current_user(request,db)
    if not user: fail(401,'Not authenticated')
    return {'id':user.id,'email':user.email,'full_name':user.full_name,'email_verified':user.email_verified,'is_admin':user.email in settings.admins}
@app.get('/api/admin/users')
def list_users(request:Request,limit:int=100,offset:int=0,db:Session=Depends(db_dep)):
    admin_guard(request,db)
    if limit<1 or limit>100 or offset<0: fail(422,'Invalid pagination')
    rows=db.scalars(select(User).order_by(User.created_at.desc()).offset(offset).limit(limit)).all()
    return {'items':[{'id':u.id,'email':u.email,'full_name':u.full_name,'email_verified':u.email_verified,'active':u.active,'created_at':u.created_at.isoformat()} for u in rows]}

@app.patch('/api/admin/users/{user_id}/status')
def set_user_status(user_id:str,body:UserStatusIn,request:Request,db:Session=Depends(db_dep)):
    admin=admin_guard(request,db)
    user=db.get(User,user_id)
    if not user: fail(404,'User not found')
    if user.id==admin.id and not body.active: fail(409,'Administrators cannot deactivate their own active session')
    user.active=body.active
    if not body.active:
        for session in db.scalars(select(LoginSession).where(LoginSession.user_id==user.id)).all(): db.delete(session)
        for session in db.scalars(select(RefreshSession).where(RefreshSession.user_id==user.id)).all(): session.revoked=True
    db.commit()
    return {'id':user.id,'active':user.active,'sessions_revoked':not body.active}

@app.post('/api/admin/clients',status_code=201)
def create_client(body:ClientIn,request:Request,db:Session=Depends(db_dep)):
    admin_guard(request,db)
    if db.get(OAuthClient,body.client_id): fail(409,'client_id already exists')
    if not body.redirect_uris or len(set(body.redirect_uris))!=len(body.redirect_uris) or any(not valid_redirect_uri(u) for u in body.redirect_uris): fail(422,'Redirect URIs must be unique HTTPS URLs (exact localhost URLs are allowed for development)')
    if not set(body.allowed_scopes).issubset({'openid','profile','email'}) or 'openid' not in body.allowed_scopes: fail(422,'Only supported OIDC scopes openid, profile and email may be granted')
    secret=random_token(40) if body.confidential else None
    client=OAuthClient(id=body.client_id,name=body.name,description=body.description,secret_hash=hash_password(secret) if secret else None,redirect_uris=body.redirect_uris,allowed_scopes=body.allowed_scopes,confidential=body.confidential)
    db.add(client);db.commit()
    return {'client_id':client.id,'client_secret':secret,'secret_displayed_once':bool(secret),'name':client.name,'redirect_uris':client.redirect_uris,'allowed_scopes':client.allowed_scopes}
@app.get('/api/admin/clients')
def list_clients(request:Request,db:Session=Depends(db_dep)):
    admin_guard(request,db)
    return {'items':[{'client_id':c.id,'name':c.name,'description':c.description,'redirect_uris':c.redirect_uris,'allowed_scopes':c.allowed_scopes,'confidential':c.confidential,'active':c.active} for c in db.scalars(select(OAuthClient).order_by(OAuthClient.created_at.desc())).all()]}
@app.post('/api/admin/clients/{client_id}/disable')
def disable_client(client_id:str,request:Request,db:Session=Depends(db_dep)):
    admin_guard(request,db);client=db.get(OAuthClient,client_id)
    if not client: fail(404,'Client not found')
    client.active=False;db.commit();return {'success':True}
@app.get('/oauth/authorize')
def authorize(request:Request,response_type:str,client_id:str,redirect_uri:str,scope:str,state:str,code_challenge:str,code_challenge_method:str='S256',nonce:str|None=None,db:Session=Depends(db_dep)):
    client=db.get(OAuthClient,client_id)
    if response_type!='code' or not client or not client.active: fail(400,'Invalid client or response_type')
    if len(state)<16 or len(state)>512 or len(nonce or '')<16: fail(400,'Strong state and nonce values are required')
    if redirect_uri not in (client.redirect_uris or []): fail(400,'redirect_uri is not registered')
    if code_challenge_method!='S256' or len(code_challenge)<43: fail(400,'PKCE S256 is required')
    scopes=set(scope.split());
    if 'openid' not in scopes or not scopes.issubset(set(client.allowed_scopes)): fail(400,'Invalid scope')
    user=current_user(request,db)
    if not user: return RedirectResponse('/login?return_to='+__import__('urllib.parse',fromlist=['quote']).quote(str(request.url),safe=''),status_code=302)
    raw=random_token(32);db.add(AuthorizationCode(code_hash=digest(raw),client_id=client.id,user_id=user.id,redirect_uri=redirect_uri,scope=' '.join(sorted(scopes)),nonce=nonce,code_challenge=code_challenge,expires_at=now()+timedelta(minutes=5)));db.commit()
    parts=urlsplit(redirect_uri)
    query=parse_qsl(parts.query,keep_blank_values=True)+[('code',raw),('state',state)]
    url=urlunsplit((parts.scheme,parts.netloc,parts.path,urlencode(query),parts.fragment))
    return RedirectResponse(url,status_code=302)
@app.post('/oauth/token')
def token(request:Request,grant_type:str=Form(...),code:str|None=Form(None),redirect_uri:str|None=Form(None),client_id:str=Form(...),client_secret:str|None=Form(None),code_verifier:str|None=Form(None),refresh_token:str|None=Form(None),db:Session=Depends(db_dep)):
    client=db.get(OAuthClient,client_id)
    if not client or not client.active: fail(401,'Invalid client')
    if client.confidential and (not client_secret or not client.secret_hash or not verify_password(client_secret,client.secret_hash)): fail(401,'Client authentication failed')
    if grant_type=='authorization_code':
        row=db.get(AuthorizationCode,digest(code or ''))
        if not row or row.used or row.expires_at.replace(tzinfo=timezone.utc)<now() or row.client_id!=client_id or row.redirect_uri!=redirect_uri or not code_verifier or not pkce_ok(code_verifier,row.code_challenge): fail(400,'Invalid authorization code or PKCE verifier')
        row.used=True;user=db.get(User,row.user_id);scope=row.scope;nonce=row.nonce
        if not user or not user.active: fail(400,'User is no longer active')
        if not user or not user.active: fail(400,'User is no longer active')
        family=str(uuid.uuid4());refresh_raw=random_token();db.add(RefreshSession(token_hash=digest(refresh_raw),family_id=family,user_id=user.id,client_id=client.id,scope=scope,expires_at=now()+timedelta(days=settings.refresh_token_days)));db.commit()
        access=issue_token(user.id,client.id,'access',timedelta(minutes=settings.access_token_minutes),{'scope':scope})
        out={'access_token':access,'token_type':'Bearer','expires_in':settings.access_token_minutes*60,'refresh_token':refresh_raw,'scope':scope}
        if 'openid' in scope: out['id_token']=issue_token(user.id,client.id,'id',timedelta(minutes=settings.access_token_minutes),{'email':user.email,'email_verified':user.email_verified,'name':user.full_name,'nonce':nonce})
        return out
    if grant_type=='refresh_token':
        row=db.get(RefreshSession,digest(refresh_token or ''))
        if not row or row.expires_at.replace(tzinfo=timezone.utc)<now() or row.client_id!=client.id: fail(400,'Invalid refresh token')
        if row.revoked:
            for reused in db.scalars(select(RefreshSession).where(RefreshSession.family_id==row.family_id)).all(): reused.revoked=True
            db.commit();fail(400,'Refresh token reuse detected; session family revoked')
        row.revoked=True;new_raw=random_token();db.add(RefreshSession(token_hash=digest(new_raw),family_id=row.family_id,user_id=row.user_id,client_id=row.client_id,scope=row.scope,expires_at=now()+timedelta(days=settings.refresh_token_days)));db.commit()
        access=issue_token(row.user_id,client.id,'access',timedelta(minutes=settings.access_token_minutes),{'scope':row.scope})
        return {'access_token':access,'token_type':'Bearer','expires_in':settings.access_token_minutes*60,'refresh_token':new_raw,'scope':row.scope}
    fail(400,'Unsupported grant_type')
@app.post('/oauth/revoke')
def revoke(token:str=Form(...),db:Session=Depends(db_dep)):
    row=db.get(RefreshSession,digest(token))
    if row: row.revoked=True;db.commit()
    return JSONResponse({},status_code=200)
@app.get('/oauth/userinfo')
def userinfo(request:Request,db:Session=Depends(db_dep)):
    auth=request.headers.get('authorization','')
    if not auth.startswith('Bearer '): fail(401,'Bearer token required')
    try: claims=jwt.decode(auth[7:],settings.jwt_public_key,algorithms=['RS256'],issuer=settings.issuer,audience=None,options={'verify_aud':False})
    except Exception: fail(401,'Invalid access token')
    if claims.get('typ')!='access': fail(401,'Access token required')
    user=db.get(User,claims['sub'])
    if not user or not user.active: fail(401,'User inactive')
    scopes=set(claims.get('scope','').split());data={'sub':user.id}
    if 'profile' in scopes: data['name']=user.full_name
    if 'email' in scopes: data.update(email=user.email,email_verified=user.email_verified)
    return data
); name:str; description:str=''; redirect_uris:list[str]; allowed_scopes:list[str]=['openid','profile','email']; confidential:bool=True
class UserStatusIn(BaseModel): active:bool

@app.get('/health')
def health(): return {'status':'ok','service':'nova-identity'}
@app.get('/.well-known/openid-configuration')
def discovery():
    base=settings.issuer.rstrip('/')
    return {'issuer':base,'authorization_endpoint':base+'/oauth/authorize','token_endpoint':base+'/oauth/token','userinfo_endpoint':base+'/oauth/userinfo','jwks_uri':base+'/.well-known/jwks.json','revocation_endpoint':base+'/oauth/revoke','response_types_supported':['code'],'subject_types_supported':['public'],'id_token_signing_alg_values_supported':['RS256'],'scopes_supported':['openid','profile','email'],'token_endpoint_auth_methods_supported':['client_secret_post','none'],'grant_types_supported':['authorization_code','refresh_token'],'code_challenge_methods_supported':['S256'],'claims_supported':['sub','email','email_verified','name']}
@app.get('/.well-known/jwks.json')
def jwks():
    if not settings.jwt_public_key: fail(503,'JWT_PUBLIC_KEY is not configured')
    if settings.jwt_public_key.lstrip().startswith('{'):
        key=json.loads(settings.jwt_public_key)
    else:
        public_key=serialization.load_pem_public_key(settings.jwt_public_key.encode())
        key=json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(public_key))
    key.update({'kid':'nova-rsa-1','use':'sig','alg':'RS256'})
    return {'keys':[key]}
@app.post('/api/auth/register',status_code=201)
def register(body:RegisterIn,request:Request,db:Session=Depends(db_dep)):
    email=str(body.email).lower()
    if email in settings.admins and (not settings.admin_bootstrap_token or not secrets.compare_digest(request.headers.get('x-nova-bootstrap-token',''),settings.admin_bootstrap_token)):
        fail(403,'Administrator account creation requires the one-time bootstrap token')
    if db.scalar(select(User).where(User.email==email)): fail(409,'Email already registered')
    user=User(email=email,full_name=body.full_name,password_hash=hash_password(body.password),email_verified=(email in settings.admins))
    db.add(user);db.commit();return {'id':user.id,'email':user.email,'email_verified':user.email_verified,'message':'Account created. Email verification delivery must be configured before production.'}
@app.post('/api/auth/login')
def login(body:LoginIn,request:Request,db:Session=Depends(db_dep)):
    user=db.scalar(select(User).where(User.email==str(body.email).lower()))
    if not user or not user.active or not verify_password(body.password,user.password_hash): fail(401,'Invalid email or password')
    raw=random_token();db.add(LoginSession(token_hash=digest(raw),user_id=user.id,expires_at=now()+timedelta(hours=12)));db.commit()
    response=JSONResponse({'user':{'id':user.id,'email':user.email,'full_name':user.full_name}})
    response.set_cookie('nova_session',raw,httponly=True,secure=settings.secure_cookies,samesite='lax',max_age=43200,path='/')
    return response
@app.post('/api/auth/logout')
def logout(request:Request,db:Session=Depends(db_dep)):
    raw=request.cookies.get('nova_session')
    if raw:
        row=db.get(LoginSession,digest(raw))
        if row: db.delete(row);db.commit()
    response=JSONResponse({'success':True});response.delete_cookie('nova_session',path='/');return response
@app.get('/api/auth/me')
def me(request:Request,db:Session=Depends(db_dep)):
    user=current_user(request,db)
    if not user: fail(401,'Not authenticated')
    return {'id':user.id,'email':user.email,'full_name':user.full_name,'email_verified':user.email_verified,'is_admin':user.email in settings.admins}
@app.post('/api/admin/clients',status_code=201)
def create_client(body:ClientIn,request:Request,db:Session=Depends(db_dep)):
    admin_guard(request,db)
    if db.get(OAuthClient,body.client_id): fail(409,'client_id already exists')
    if not body.redirect_uris or len(set(body.redirect_uris))!=len(body.redirect_uris) or any(not valid_redirect_uri(u) for u in body.redirect_uris): fail(422,'Redirect URIs must be unique HTTPS URLs (exact localhost URLs are allowed for development)')
    if not set(body.allowed_scopes).issubset({'openid','profile','email'}) or 'openid' not in body.allowed_scopes: fail(422,'Only supported OIDC scopes openid, profile and email may be granted')
    secret=random_token(40) if body.confidential else None
    client=OAuthClient(id=body.client_id,name=body.name,description=body.description,secret_hash=hash_password(secret) if secret else None,redirect_uris=body.redirect_uris,allowed_scopes=body.allowed_scopes,confidential=body.confidential)
    db.add(client);db.commit()
    return {'client_id':client.id,'client_secret':secret,'secret_displayed_once':bool(secret),'name':client.name,'redirect_uris':client.redirect_uris,'allowed_scopes':client.allowed_scopes}
@app.get('/api/admin/clients')
def list_clients(request:Request,db:Session=Depends(db_dep)):
    admin_guard(request,db)
    return {'items':[{'client_id':c.id,'name':c.name,'description':c.description,'redirect_uris':c.redirect_uris,'allowed_scopes':c.allowed_scopes,'confidential':c.confidential,'active':c.active} for c in db.scalars(select(OAuthClient).order_by(OAuthClient.created_at.desc())).all()]}
@app.post('/api/admin/clients/{client_id}/disable')
def disable_client(client_id:str,request:Request,db:Session=Depends(db_dep)):
    admin_guard(request,db);client=db.get(OAuthClient,client_id)
    if not client: fail(404,'Client not found')
    client.active=False;db.commit();return {'success':True}
@app.get('/oauth/authorize')
def authorize(request:Request,response_type:str,client_id:str,redirect_uri:str,scope:str,state:str,code_challenge:str,code_challenge_method:str='S256',nonce:str|None=None,db:Session=Depends(db_dep)):
    client=db.get(OAuthClient,client_id)
    if response_type!='code' or not client or not client.active: fail(400,'Invalid client or response_type')
    if len(state)<16 or len(state)>512 or len(nonce or '')<16: fail(400,'Strong state and nonce values are required')
    if redirect_uri not in (client.redirect_uris or []): fail(400,'redirect_uri is not registered')
    if code_challenge_method!='S256' or len(code_challenge)<43: fail(400,'PKCE S256 is required')
    scopes=set(scope.split());
    if 'openid' not in scopes or not scopes.issubset(set(client.allowed_scopes)): fail(400,'Invalid scope')
    user=current_user(request,db)
    if not user: return RedirectResponse('/login?return_to='+__import__('urllib.parse',fromlist=['quote']).quote(str(request.url),safe=''),status_code=302)
    raw=random_token(32);db.add(AuthorizationCode(code_hash=digest(raw),client_id=client.id,user_id=user.id,redirect_uri=redirect_uri,scope=' '.join(sorted(scopes)),nonce=nonce,code_challenge=code_challenge,expires_at=now()+timedelta(minutes=5)));db.commit()
    parts=urlsplit(redirect_uri)
    query=parse_qsl(parts.query,keep_blank_values=True)+[('code',raw),('state',state)]
    url=urlunsplit((parts.scheme,parts.netloc,parts.path,urlencode(query),parts.fragment))
    return RedirectResponse(url,status_code=302)
@app.post('/oauth/token')
def token(request:Request,grant_type:str=Form(...),code:str|None=Form(None),redirect_uri:str|None=Form(None),client_id:str=Form(...),client_secret:str|None=Form(None),code_verifier:str|None=Form(None),refresh_token:str|None=Form(None),db:Session=Depends(db_dep)):
    client=db.get(OAuthClient,client_id)
    if not client or not client.active: fail(401,'Invalid client')
    if client.confidential and (not client_secret or not client.secret_hash or not verify_password(client_secret,client.secret_hash)): fail(401,'Client authentication failed')
    if grant_type=='authorization_code':
        row=db.get(AuthorizationCode,digest(code or ''))
        if not row or row.used or row.expires_at.replace(tzinfo=timezone.utc)<now() or row.client_id!=client_id or row.redirect_uri!=redirect_uri or not code_verifier or not pkce_ok(code_verifier,row.code_challenge): fail(400,'Invalid authorization code or PKCE verifier')
        row.used=True;user=db.get(User,row.user_id);scope=row.scope;nonce=row.nonce
        if not user or not user.active: fail(400,'User is no longer active')
        if not user or not user.active: fail(400,'User is no longer active')
        family=str(uuid.uuid4());refresh_raw=random_token();db.add(RefreshSession(token_hash=digest(refresh_raw),family_id=family,user_id=user.id,client_id=client.id,scope=scope,expires_at=now()+timedelta(days=settings.refresh_token_days)));db.commit()
        access=issue_token(user.id,client.id,'access',timedelta(minutes=settings.access_token_minutes),{'scope':scope})
        out={'access_token':access,'token_type':'Bearer','expires_in':settings.access_token_minutes*60,'refresh_token':refresh_raw,'scope':scope}
        if 'openid' in scope: out['id_token']=issue_token(user.id,client.id,'id',timedelta(minutes=settings.access_token_minutes),{'email':user.email,'email_verified':user.email_verified,'name':user.full_name,'nonce':nonce})
        return out
    if grant_type=='refresh_token':
        row=db.get(RefreshSession,digest(refresh_token or ''))
        if not row or row.expires_at.replace(tzinfo=timezone.utc)<now() or row.client_id!=client.id: fail(400,'Invalid refresh token')
        if row.revoked:
            for reused in db.scalars(select(RefreshSession).where(RefreshSession.family_id==row.family_id)).all(): reused.revoked=True
            db.commit();fail(400,'Refresh token reuse detected; session family revoked')
        row.revoked=True;new_raw=random_token();db.add(RefreshSession(token_hash=digest(new_raw),family_id=row.family_id,user_id=row.user_id,client_id=row.client_id,scope=row.scope,expires_at=now()+timedelta(days=settings.refresh_token_days)));db.commit()
        access=issue_token(row.user_id,client.id,'access',timedelta(minutes=settings.access_token_minutes),{'scope':row.scope})
        return {'access_token':access,'token_type':'Bearer','expires_in':settings.access_token_minutes*60,'refresh_token':new_raw,'scope':row.scope}
    fail(400,'Unsupported grant_type')
@app.post('/oauth/revoke')
def revoke(token:str=Form(...),db:Session=Depends(db_dep)):
    row=db.get(RefreshSession,digest(token))
    if row: row.revoked=True;db.commit()
    return JSONResponse({},status_code=200)
@app.get('/oauth/userinfo')
def userinfo(request:Request,db:Session=Depends(db_dep)):
    auth=request.headers.get('authorization','')
    if not auth.startswith('Bearer '): fail(401,'Bearer token required')
    try: claims=jwt.decode(auth[7:],settings.jwt_public_key,algorithms=['RS256'],issuer=settings.issuer,audience=None,options={'verify_aud':False})
    except Exception: fail(401,'Invalid access token')
    if claims.get('typ')!='access': fail(401,'Access token required')
    user=db.get(User,claims['sub'])
    if not user or not user.active: fail(401,'User inactive')
    scopes=set(claims.get('scope','').split());data={'sub':user.id}
    if 'profile' in scopes: data['name']=user.full_name
    if 'email' in scopes: data.update(email=user.email,email_verified=user.email_verified)
    return data

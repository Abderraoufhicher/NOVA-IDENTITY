import base64, hashlib
from urllib.parse import urlparse, parse_qs
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from app.main import app, db_dep
from app.db import Base
from app.config import settings
from app.security import hash_password, verify_password, pkce_ok

def test_health_and_discovery():
    client=TestClient(app)
    assert client.get('/health').json()['status']=='ok'
    discovery=client.get('/.well-known/openid-configuration').json()
    assert discovery['code_challenge_methods_supported']==['S256']
    assert discovery['authorization_endpoint'].endswith('/oauth/authorize')

def test_password_hash_is_not_plaintext():
    hashed=hash_password('a-very-long-test-password')
    assert hashed!='a-very-long-test-password'
    assert verify_password('a-very-long-test-password',hashed)
    assert not verify_password('wrong-password',hashed)

def test_pkce_s256():
    verifier='dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'
    challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
    assert pkce_ok(verifier,challenge)
    assert not pkce_ok('incorrect',challenge)

def test_oidc_authorization_code_pkce_and_single_use(monkeypatch):
    engine=create_engine('sqlite://',connect_args={'check_same_thread':False},poolclass=StaticPool)
    TestingSession=sessionmaker(bind=engine,autoflush=False,expire_on_commit=False)
    Base.metadata.create_all(bind=engine)
    def override_db():
        db=TestingSession()
        try: yield db
        finally: db.close()
    app.dependency_overrides[db_dep]=override_db
    key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
    private=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()).decode()
    public=key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    monkeypatch.setattr(settings,'jwt_private_key',private)
    monkeypatch.setattr(settings,'jwt_public_key',public)
    monkeypatch.setattr(settings,'issuer','http://testserver')
    monkeypatch.setattr(settings,'admin_emails','root@nova.com')
    monkeypatch.setattr(settings,'admin_bootstrap_token','one-time-bootstrap-secret')
    try:
        with TestClient(app) as client:
            created=client.post('/api/auth/register',headers={'X-NOVA-Bootstrap-Token':'one-time-bootstrap-secret'},json={'email':'root@nova.com','password':'a-long-test-password-123','full_name':'NOVA Admin'})
            assert created.status_code==201
            assert created.json()['email_verified'] is True
            login=client.post('/api/auth/login',json={'email':'root@nova.com','password':'a-long-test-password-123'})
            assert login.status_code==200
            guest=client.post('/api/auth/register',json={'email':'guest@nova.com','password':'another-long-password-123','full_name':'Guest User'})
            assert guest.status_code==201
            directory=client.get('/api/admin/users').json()['items']
            guest_record=next(item for item in directory if item['email']=='guest@nova.com')
            disabled=client.patch('/api/admin/users/'+guest_record['id']+'/status',json={'active':False})
            assert disabled.status_code==200 and disabled.json()['sessions_revoked'] is True
            own_disable=client.patch('/api/admin/users/'+created.json()['id']+'/status',json={'active':False})
            assert own_disable.status_code==409
            bad_redirect=client.post('/api/admin/clients',json={'client_id':'bad-redirect','name':'Bad Redirect','redirect_uris':['http://localhost.attacker.test/callback'],'allowed_scopes':['openid'],'confidential':True})
            assert bad_redirect.status_code==422
            redirect_uri='https://erp.example.test/oidc/callback?source=nova'
            registered=client.post('/api/admin/clients',json={'client_id':'nova-erp-test','name':'NOVA ERP Test','redirect_uris':[redirect_uri],'allowed_scopes':['openid','profile','email'],'confidential':True})
            assert registered.status_code==201
            secret=registered.json()['client_secret']
            verifier='b'*64
            challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
            auth=client.get('/oauth/authorize',params={'response_type':'code','client_id':'nova-erp-test','redirect_uri':redirect_uri,'scope':'openid profile email','state':'state-value-long-enough-123','nonce':'nonce-value-long-enough-123','code_challenge':challenge,'code_challenge_method':'S256'},follow_redirects=False)
            assert auth.status_code==302
            callback=urlparse(auth.headers['location'])
            params=parse_qs(callback.query)
            assert callback.netloc=='erp.example.test'
            assert params['source']==['nova']
            assert params['state']==['state-value-long-enough-123']
            code=params['code'][0]
            token_data={'grant_type':'authorization_code','code':code,'redirect_uri':redirect_uri,'client_id':'nova-erp-test','client_secret':secret,'code_verifier':verifier}
            tokens=client.post('/oauth/token',data=token_data)
            assert tokens.status_code==200
            result=tokens.json()
            claims=jwt.decode(result['id_token'],public,algorithms=['RS256'],issuer='http://testserver',audience='nova-erp-test')
            assert claims['nonce']=='nonce-value-long-enough-123'
            assert result['token_type']=='Bearer'
            replay=client.post('/oauth/token',data=token_data)
            assert replay.status_code==400
            assert client.get('/.well-known/jwks.json').json()['keys'][0]['kid']=='nova-rsa-1'
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()

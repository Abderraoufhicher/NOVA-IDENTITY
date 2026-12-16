import base64, hashlib, secrets
from datetime import datetime, timedelta, timezone
import jwt
from pwdlib import PasswordHash
from .config import settings

passwords = PasswordHash.recommended()
def hash_password(value: str) -> str: return passwords.hash(value)
def verify_password(value: str, hashed: str) -> bool: return passwords.verify(value, hashed)
def digest(value: str) -> str: return hashlib.sha256(value.encode()).hexdigest()
def random_token(n: int=48) -> str: return secrets.token_urlsafe(n)
def b64url(data: bytes) -> str: return base64.urlsafe_b64encode(data).rstrip(b'=').decode()
def pkce_ok(verifier: str, challenge: str) -> bool:
    return secrets.compare_digest(b64url(hashlib.sha256(verifier.encode()).digest()), challenge)
def issue_token(subject: str, audience: str, token_type: str, expires: timedelta, extra=None) -> str:
    now=datetime.now(timezone.utc)
    payload={'iss':settings.issuer.rstrip('/'),'sub':subject,'aud':audience,'iat':now,'nbf':now,'exp':now+expires,'jti':random_token(16),'typ':token_type}
    payload.update(extra or {})
    if not settings.jwt_private_key: raise RuntimeError('JWT_PRIVATE_KEY is not configured; configure a persistent RSA private key')
    return jwt.encode(payload, settings.jwt_private_key, algorithm='RS256', headers={'kid':'nova-rsa-1'})

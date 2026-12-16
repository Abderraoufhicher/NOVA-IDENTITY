import base64, hashlib
from fastapi.testclient import TestClient
from app.main import app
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

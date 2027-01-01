"""End-to-end test of the real Authlib sign-in code against a stand-in Google.

The stand-in signs ID tokens with its own RSA key, the way Google does, so
Authlib's checks (signature, issuer, audience, expiry, nonce) really run.
"""

import time
from urllib.parse import parse_qs, urlsplit

import pytest
from authlib.jose import JsonWebKey, jwt

import app as auth_app

CLIENT_ID = "test-client.apps.googleusercontent.com"
ISSUER = "https://accounts.google.com"
METADATA = {
    "issuer": ISSUER,
    "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
    "token_endpoint": "https://oauth2.googleapis.com/token",
    "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
    "id_token_signing_alg_values_supported": ["RS256"],
}

GOOGLE_KEY = JsonWebKey.generate_key("RSA", 2048, is_private=True, options={"kid": "google-1"})
ATTACKER_KEY = JsonWebKey.generate_key("RSA", 2048, is_private=True, options={"kid": "google-1"})


def make_id_token(nonce, key=GOOGLE_KEY, **overrides):
    now = int(time.time())
    claims = {
        "iss": ISSUER, "aud": CLIENT_ID, "sub": "123", "iat": now, "exp": now + 3600,
        "nonce": nonce, "email": "staff@zibanka.com", "email_verified": True, "hd": "zibanka.com",
    }
    claims.update(overrides)
    return jwt.encode({"alg": "RS256", "kid": "google-1"}, claims, key).decode()


@pytest.fixture
def env(tmp_path, monkeypatch):
    users = tmp_path / "allowed_users.csv"
    users.write_text("email,role,active\nstaff@zibanka.com,employee,yes\n")
    application = auth_app.create_app({
        "SECRET_KEY": "test", "USERS_FILE": str(users), "SESSION_COOKIE_SECURE": False,
        "GOOGLE_CLIENT_ID": CLIENT_ID, "GOOGLE_CLIENT_SECRET": "secret",
    })
    google = application.extensions["google_oauth"]
    public_jwks = {"keys": [GOOGLE_KEY.as_dict(is_private=False)]}
    monkeypatch.setattr(google, "load_server_metadata", lambda: METADATA)
    monkeypatch.setattr(google, "fetch_jwk_set", lambda force=False: public_jwks)
    return application.test_client(), google, monkeypatch


def start(client):
    response = client.get("/auth/start?next=/dubbing/")
    query = parse_qs(urlsplit(response.headers["Location"]).query)
    return response, {k: v[0] for k, v in query.items()}


def finish(client, google, monkeypatch, state, id_token):
    monkeypatch.setattr(google, "fetch_access_token", lambda **kw: {
        "access_token": "a", "token_type": "Bearer", "expires_in": 3600, "id_token": id_token})
    return client.get(f"/auth/callback?code=abc&state={state}")


def check(client):
    return client.get("/auth/check", headers={"X-Original-URI": "/dubbing/"}).status_code


def test_redirect_to_google_has_the_right_parameters(env):
    client, _, _ = env
    response, q = start(client)
    assert response.headers["Location"].startswith(METADATA["authorization_endpoint"])
    assert q["client_id"] == CLIENT_ID
    assert q["redirect_uri"] == "https://tools.zibanka.com/auth/callback"
    assert q["response_type"] == "code"
    assert set(q["scope"].split()) == {"openid", "email", "profile"}
    assert q["hd"] == "zibanka.com" and q["prompt"] == "select_account"
    assert q["state"] and q["nonce"]


def test_genuine_token_signs_in(env):
    client, google, mp = env
    _, q = start(client)
    response = finish(client, google, mp, q["state"], make_id_token(q["nonce"]))
    assert response.headers["Location"] == "/dubbing/"
    assert check(client) == 200


@pytest.mark.parametrize("bad", [
    {"key": ATTACKER_KEY},                       # forged: not signed by Google
    {"aud": "someone-elses-app"},                # token meant for another app
    {"iss": "https://evil.example"},             # not issued by Google
    {"exp": int(time.time()) - 600},             # expired 10 minutes ago (beyond the 2-minute clock leeway)
    {"nonce": "replayed-nonce"},                 # replayed from another sign-in
])
def test_bad_tokens_are_rejected(env, bad):
    client, google, mp = env
    _, q = start(client)
    bad = dict(bad)
    key = bad.pop("key", GOOGLE_KEY)
    claims = {"nonce": q["nonce"], **bad}
    nonce = claims.pop("nonce")
    response = finish(client, google, mp, q["state"], make_id_token(nonce, key=key, **claims))
    assert "error=" in response.headers["Location"]
    assert check(client) == 401


def test_wrong_state_is_rejected(env):
    client, google, mp = env
    _, q = start(client)
    response = finish(client, google, mp, "forged-state", make_id_token(q["nonce"]))
    assert "error=failed" in response.headers["Location"]
    assert check(client) == 401


def test_personal_gmail_rejected_even_with_genuine_token(env):
    client, google, mp = env
    _, q = start(client)
    token = make_id_token(q["nonce"], email="staff@gmail.com", hd=None)
    response = finish(client, google, mp, q["state"], token)
    assert "error=domain" in response.headers["Location"]

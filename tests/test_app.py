import time

import pytest
from flask import redirect

import app as auth_app


class FakeGoogle:
    """Stands in for Google: returns whatever sign-in result a test sets."""

    def __init__(self):
        self.result = None
        self.last_redirect = None

    def authorize_redirect(self, redirect_uri, **kwargs):
        self.last_redirect = (redirect_uri, kwargs)
        return redirect("https://accounts.google.com/fake")

    def authorize_access_token(self):
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


@pytest.fixture
def setup(tmp_path):
    users = tmp_path / "allowed_users.csv"
    users.write_text(
        "# comment line\n"
        "email,role,active\n"
        "staff@zibanka.com,employee,yes\n"
        "Clients@Zibanka.com,client,yes\n"
        "gone@zibanka.com,employee,no\n"
    )
    google = FakeGoogle()
    application = auth_app.create_app(
        {"SECRET_KEY": "test", "USERS_FILE": str(users), "SESSION_COOKIE_SECURE": False,
         "PUBLIC_URL": "https://tools.zibanka.com", "TESTING": True},
        oauth_client=google,
    )
    return application, application.test_client(), google, users


def sign_in(client, google, email, hd="zibanka.com", verified=True, next_url="/dubbing/"):
    google.result = {"userinfo": {"email": email, "hd": hd, "email_verified": verified}}
    client.get(f"/auth/start?next={next_url}")
    return client.get("/auth/callback")


def check(client, uri="/dubbing/"):
    return client.get("/auth/check", headers={"X-Original-URI": uri})


def test_not_signed_in_gets_401(setup):
    _, client, _, _ = setup
    assert check(client).status_code == 401


def test_start_asks_google_for_company_accounts(setup):
    _, client, google, _ = setup
    client.get("/auth/start?next=/dubbing/")
    uri, kwargs = google.last_redirect
    assert uri == "https://tools.zibanka.com/auth/callback"
    assert kwargs["hd"] == "zibanka.com"


def test_allowed_employee_signs_in_and_returns_to_page(setup):
    _, client, google, _ = setup
    response = sign_in(client, google, "staff@zibanka.com")
    assert response.status_code == 302
    assert response.headers["Location"] == "/dubbing/"
    ok = check(client)
    assert ok.status_code == 200
    assert ok.headers["X-Auth-Role"] == "employee"


def test_email_case_does_not_matter(setup):
    _, client, google, _ = setup
    sign_in(client, google, "clients@zibanka.com")
    assert check(client).headers["X-Auth-Role"] == "client"


@pytest.mark.parametrize("email,hd,verified,error", [
    ("someone@gmail.com", "", True, "domain"),
    ("staff@zibanka.com", "other.com", True, "domain"),
    ("staff@zibanka.com", "zibanka.com", False, "domain"),
    ("stranger@zibanka.com", "zibanka.com", True, "not_allowed"),
    ("gone@zibanka.com", "zibanka.com", True, "not_allowed"),
])
def test_rejected_sign_ins(setup, email, hd, verified, error):
    _, client, google, _ = setup
    response = sign_in(client, google, email, hd=hd, verified=verified)
    assert f"error={error}" in response.headers["Location"]
    assert check(client).status_code == 401


def test_failed_google_step_shows_error(setup):
    _, client, google, _ = setup
    google.result = ValueError("bad state")
    client.get("/auth/start")
    response = client.get("/auth/callback")
    assert "error=failed" in response.headers["Location"]


def test_session_ends_after_one_hour_idle(setup, monkeypatch):
    _, client, google, _ = setup
    sign_in(client, google, "staff@zibanka.com")
    start = time.time()
    monkeypatch.setattr(auth_app.time, "time", lambda: start + 59 * 60)
    assert check(client).status_code == 200  # 59 minutes idle: still in, and refreshed
    monkeypatch.setattr(auth_app.time, "time", lambda: start + 59 * 60 + 61 * 60)
    assert check(client).status_code == 401  # then 61 minutes idle: out


def test_activity_keeps_session_alive(setup, monkeypatch):
    _, client, google, _ = setup
    sign_in(client, google, "staff@zibanka.com")
    start = time.time()
    for minutes in (30, 60, 90, 120, 150):
        monkeypatch.setattr(auth_app.time, "time", lambda m=minutes: start + m * 60)
        assert check(client).status_code == 200


def test_removing_from_list_takes_effect_immediately(setup):
    _, client, google, users = setup
    sign_in(client, google, "staff@zibanka.com")
    assert check(client).status_code == 200
    time.sleep(0.01)
    users.write_text("email,role,active\nstaff@zibanka.com,employee,no\n")
    import os
    os.utime(users, (time.time() + 5, time.time() + 5))
    assert check(client).status_code == 401


def test_logout(setup):
    _, client, google, _ = setup
    sign_in(client, google, "staff@zibanka.com")
    assert client.get("/auth/logout").status_code == 200
    assert check(client).status_code == 401


@pytest.mark.parametrize("target,expected", [
    ("/dubbing/", "/dubbing/"),
    ("/srt/status/1?x=2", "/srt/status/1?x=2"),
    ("https://evil.com/", "/"),
    ("//evil.com/", "/"),
    ("/\\evil.com", "/"),
    ("evil.com", "/"),
    ("/auth/logout", "/"),
    ("", "/"),
    (None, "/"),
])
def test_safe_next(target, expected):
    assert auth_app.safe_next(target) == expected


def test_role_paths(setup, monkeypatch):
    _, client, google, _ = setup
    monkeypatch.setitem(auth_app.ROLE_PATHS, "client", ["/dubbing-qc/"])
    sign_in(client, google, "clients@zibanka.com")
    assert check(client, "/dubbing-qc/session/1").status_code == 200
    assert check(client, "/dubbing-qc").status_code == 200
    assert check(client, "/dubbing/").status_code == 403
    assert check(client, "/").status_code == 403


def test_login_page_shows_button(setup):
    _, client, _, _ = setup
    page = client.get("/auth/login?next=/srt/").get_data(as_text=True)
    assert "Sign in with Google" in page
    assert "/auth/start?next=/srt/" in page


def test_cookie_flags(tmp_path):
    users = tmp_path / "u.csv"
    users.write_text("email,role,active\nstaff@zibanka.com,employee,yes\n")
    google = FakeGoogle()
    application = auth_app.create_app({"SECRET_KEY": "x", "USERS_FILE": str(users)}, oauth_client=google)
    client = application.test_client()
    google.result = {"userinfo": {"email": "staff@zibanka.com", "hd": "zibanka.com", "email_verified": True}}
    client.get("/auth/start")
    cookie = client.get("/auth/callback").headers["Set-Cookie"]
    assert "Secure" in cookie and "HttpOnly" in cookie and "SameSite=Lax" in cookie

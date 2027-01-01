"""Sign-in service for tools.zibanka.com.

Nginx asks this service, before every page, whether the visitor is signed in
(GET /auth/check). Visitors who aren't are sent to /auth/login, which signs
them in with their zibanka.com Google account.

Rules:
- Only Google accounts on ALLOWED_DOMAIN (zibanka.com) can sign in.
- The email must also be in the allowed list (USERS_FILE) and marked active.
- A session ends after IDLE_MINUTES (60) without any page visit.
- Each role (employee, client) can open the paths listed in ROLE_PATHS.
"""

import csv
import os
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

from authlib.integrations.flask_client import OAuth
from dotenv import load_dotenv
from flask import Flask, redirect, render_template, request, session, url_for

load_dotenv(Path(__file__).with_name(".env"))

GOOGLE_METADATA_URL = "https://accounts.google.com/.well-known/openid-configuration"

# Which paths each role may open. "/" means every path.
# To limit clients later, change the client list, e.g. ["/", "/dubbing/"] -> see README.
ROLE_PATHS = {
    "employee": ["/"],
    "client": ["/"],
}


def _env_bool(name, default):
    return os.environ.get(name, default).strip().lower() in {"1", "true", "yes"}


class UserList:
    """The allowed-email list: a CSV file with columns email, role, active.

    The file is re-read whenever it changes, so edits apply without a restart.
    """

    def __init__(self, path):
        self.path = Path(path)
        self._lock = threading.Lock()
        self._mtime = None
        self._users = {}

    def _load(self):
        users = {}
        with self.path.open(newline="", encoding="utf-8") as handle:
            rows = (line for line in handle if line.strip() and not line.lstrip().startswith("#"))
            for row in csv.DictReader(rows):
                email = (row.get("email") or "").strip().lower()
                role = (row.get("role") or "").strip().lower()
                active = (row.get("active") or "").strip().lower() in {"yes", "true", "1"}
                if email and role in ROLE_PATHS and active:
                    users[email] = role
        return users

    def role_for(self, email):
        """Return the user's role, or None if they aren't allowed in."""
        try:
            mtime = self.path.stat().st_mtime
        except FileNotFoundError:
            return None
        with self._lock:
            if mtime != self._mtime:
                self._users = self._load()
                self._mtime = mtime
            return self._users.get((email or "").strip().lower())


def path_allowed(role, path):
    for prefix in ROLE_PATHS.get(role, []):
        if prefix == "/" or path == prefix.rstrip("/") or path.startswith(prefix):
            return True
    return False


def safe_next(target):
    """Only allow redirects to a path on this site, never to another site."""
    if not target:
        return "/"
    parts = urlsplit(target)
    if parts.scheme or parts.netloc or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return "/"
    if target.startswith("/auth/"):
        return "/"
    return target


def create_app(config=None, oauth_client=None):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY"),
        GOOGLE_CLIENT_ID=os.environ.get("GOOGLE_CLIENT_ID"),
        GOOGLE_CLIENT_SECRET=os.environ.get("GOOGLE_CLIENT_SECRET"),
        PUBLIC_URL=os.environ.get("PUBLIC_URL", "https://tools.zibanka.com").rstrip("/"),
        ALLOWED_DOMAIN=os.environ.get("ALLOWED_DOMAIN", "zibanka.com").lower(),
        USERS_FILE=os.environ.get("USERS_FILE", str(Path(__file__).with_name("allowed_users.csv"))),
        IDLE_MINUTES=int(os.environ.get("IDLE_MINUTES", "60")),
        SESSION_COOKIE_NAME="zibanka_tools_session",
        SESSION_COOKIE_SECURE=_env_bool("COOKIE_SECURE", "true"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    if config:
        app.config.update(config)
    if not app.config["SECRET_KEY"]:
        raise RuntimeError("SECRET_KEY is not set (see .env.example)")

    idle_seconds = app.config["IDLE_MINUTES"] * 60
    # The cookie expires with the idle window; each visit pushes it forward.
    app.config["PERMANENT_SESSION_LIFETIME"] = idle_seconds
    users = UserList(app.config["USERS_FILE"])

    if oauth_client is None:
        oauth = OAuth(app)
        oauth_client = oauth.register(
            name="google",
            client_id=app.config["GOOGLE_CLIENT_ID"],
            client_secret=app.config["GOOGLE_CLIENT_SECRET"],
            server_metadata_url=GOOGLE_METADATA_URL,
            client_kwargs={"scope": "openid email profile"},
        )
    app.extensions["google_oauth"] = oauth_client

    def current_user():
        """The signed-in user's (email, role), or None. Ends idle sessions."""
        email = session.get("email")
        last_seen = session.get("last_seen", 0)
        if not email:
            return None
        if time.time() - last_seen > idle_seconds:
            session.clear()
            return None
        role = users.role_for(email)
        if role is None:  # removed from the list or marked inactive
            session.clear()
            return None
        return email, role

    def touch():
        # Refresh at most once a minute, so most checks send no new cookie.
        now = time.time()
        if now - session.get("last_seen", 0) > 60:
            session["last_seen"] = now
            session.permanent = True

    @app.get("/auth/check")
    def check():
        """Called by Nginx before every page. 200 = let in, 401 = sign in, 403 = no access."""
        user = current_user()
        if user is None:
            return "", 401
        email, role = user
        original = urlsplit(request.headers.get("X-Original-URI", "/")).path or "/"
        if not path_allowed(role, original):
            return "", 403
        touch()
        return "", 200, {"X-Auth-Email": email, "X-Auth-Role": role}

    @app.get("/auth/login")
    def login():
        next_url = safe_next(request.args.get("next"))
        if current_user():
            return redirect(next_url)
        error = request.args.get("error")
        return render_template("login.html", next_url=next_url, error=error)

    @app.get("/auth/start")
    def start():
        session["next"] = safe_next(request.args.get("next"))
        redirect_uri = app.config["PUBLIC_URL"] + "/auth/callback"
        return app.extensions["google_oauth"].authorize_redirect(
            redirect_uri,
            hd=app.config["ALLOWED_DOMAIN"],  # Google shows only company accounts
            prompt="select_account",
        )

    @app.get("/auth/callback")
    def callback():
        next_url = safe_next(session.pop("next", "/"))
        try:
            token = app.extensions["google_oauth"].authorize_access_token()
        except Exception:  # cancelled, expired or tampered sign-in
            app.logger.warning("Google sign-in failed", exc_info=True)
            return redirect(url_for("login", error="failed", next=next_url))
        # Authlib has already checked the ID token's signature, issuer,
        # audience, expiry and nonce; these are our own rules on top.
        info = token.get("userinfo") or {}
        email = (info.get("email") or "").lower()
        domain_ok = (info.get("hd") or "").lower() == app.config["ALLOWED_DOMAIN"]
        if not (info.get("email_verified") and domain_ok and email.endswith("@" + app.config["ALLOWED_DOMAIN"])):
            app.logger.warning("Rejected sign-in from %s (wrong domain)", email or "unknown")
            return redirect(url_for("login", error="domain", next=next_url))
        role = users.role_for(email)
        if role is None:
            app.logger.warning("Rejected sign-in from %s (not on the allowed list)", email)
            return redirect(url_for("login", error="not_allowed", next=next_url))
        session.clear()
        session["email"] = email
        session["last_seen"] = time.time()
        session.permanent = True
        app.logger.info("%s signed in as %s", email, role)
        return redirect(next_url)

    @app.route("/auth/logout", methods=["GET", "POST"])
    def logout():
        session.clear()
        return render_template("logged_out.html")

    @app.get("/auth/no-access")
    def no_access():
        return render_template("no_access.html"), 403

    @app.get("/auth/health")
    def health():
        return {"ok": True}

    @app.errorhandler(404)
    def not_found(_error):
        return "Not found", 404

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=int(os.environ.get("PORT", "5090")))

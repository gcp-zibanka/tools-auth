# tools_auth

Sign-in service for **tools.zibanka.com**. Before every page, Nginx asks this
service whether the visitor is signed in. If not, they see a "Sign in with
Google" page.

- Only **zibanka.com** Google accounts can sign in.
- The email must also be on the **allowed list** (`allowed_users.csv`) and marked active.
- A session ends after **1 hour without any page visit**.
- Each person has a **role** (`employee` or `client`). Both can open every tool for now.

## How it fits together

```
Browser ──HTTPS──> Nginx ──"signed in?"──> tools_auth (127.0.0.1:5090)
                     │                         │
                     │   yes: open the tool    │ no: /auth/login
                     ▼                         ▼
              the app (5000–5080)       Google sign-in ──> back to the page
```

| Address | What it does |
|---|---|
| `/auth/login` | The sign-in page |
| `/auth/start` | Sends the visitor to Google |
| `/auth/callback` | Google sends them back here; checks the domain and the allowed list |
| `/auth/logout` | Signs out |
| `/auth/check` | Used only by Nginx (200 = let in, 401 = sign in, 403 = no access) |
| `/auth/no-access` | Shown when someone's role can't open a tool |

## The allowed list

`allowed_users.csv` lives on the server only. It is not in this repo, so the
staff list stays private. Format:

```
email,role,active
someone@zibanka.com,employee,yes
clients@zibanka.com,client,yes
former.staff@zibanka.com,employee,no
```

Edit it on the server:

```bash
sudo -u webserver nano /home/webserver/zibanka2/tools_auth/allowed_users.csv
```

Changes apply on the person's next click; no restart needed. Setting someone
to `no` signs them out straight away.

## Limiting what clients can open (later)

In `app.py`, change `ROLE_PATHS`. Paths end with `/`. For example, to let
clients open only Dubbing QC:

```python
ROLE_PATHS = {
    "employee": ["/"],
    "client": ["/dubbing-qc/"],
}
```

Then restart: `sudo systemctl restart tools-auth`.

## Settings (`.env` on the server)

See `.env.example`. `.env` holds the Google client secret and the session key,
so it is never committed.

## Install on the server

Needs HTTPS working first (Google only sends sign-ins back to `https://`).

```bash
# 1. Get the code
cd /home/webserver/zibanka2
sudo git clone https://github.com/<owner>/tools_auth.git
sudo chown -R webserver:webserver tools_auth
cd tools_auth

# 2. Python environment
sudo -u webserver python3 -m venv venv
sudo -u webserver venv/bin/pip install -r requirements.txt

# 3. Settings and the allowed list
sudo -u webserver cp .env.example .env
sudo -u webserver nano .env                      # fill in the Google ID, secret and SECRET_KEY
sudo -u webserver cp allowed_users.example.csv allowed_users.csv
sudo -u webserver nano allowed_users.csv         # the real list
sudo chmod 600 .env

# 4. Run it as a service (starts after reboots, restarts if it crashes)
sudo cp deploy/tools-auth.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now tools-auth
curl -s http://127.0.0.1:5090/auth/health        # {"ok":true}

# 5. Switch on the sign-in in Nginx
sudo cp deploy/nginx-tools-auth.conf /etc/nginx/snippets/tools-auth.conf
sudo nano /etc/nginx/sites-available/tools       # add: include snippets/tools-auth.conf;  inside the "listen 443" server block
sudo nginx -t && sudo systemctl reload nginx
```

To turn the sign-in off again: remove the `include` line, then
`sudo nginx -t && sudo systemctl reload nginx`.

## Logs

```bash
sudo journalctl -u tools-auth -f     # sign-ins, rejections and errors
```

## Tests

```bash
pip install -r requirements.txt pytest
python -m pytest
```

The tests use a stand-in Google that signs tokens the way Google does, so they
cover forged, expired, replayed and wrong-audience tokens as well as the
domain, allowed-list, idle-timeout and redirect rules.

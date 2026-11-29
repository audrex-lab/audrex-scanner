"""Sign-in for the hosted MCP connector, delegated to a GitHub App.

Claude (or any MCP client) talks OAuth 2.1 to this server: dynamic client registration,
authorization code with PKCE, refresh tokens. The actual login is delegated to GitHub:
`/authorize` redirects to the GitHub App's sign-in page, `/github/callback` receives the
GitHub user token, and we then issue our own tokens to the MCP client.

Security properties:
- The GitHub App only has read access to repository contents and metadata, on the
  repositories the user chose when installing it.
- Tokens we issue are random and stored only as SHA-256 hashes.
- GitHub user tokens are encrypted at rest (Fernet) with AUDREX_MCP_SECRET_KEY.
- Everything lives in one SQLite file (AUDREX_MCP_DB) on the instance's own volume.
- AUDREX_MCP_ALLOWED_USERS (comma-separated GitHub logins) limits who may sign in. Removing a
  login also locks out that user's existing sessions on the next request.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional

from cryptography.fernet import Fernet
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

SCOPE = "audrex"
ACCESS_TTL = 3600  # 1 hour
REFRESH_TTL = 30 * 24 * 3600  # 30 days
CODE_TTL = 300
PENDING_TTL = 600


class NotAllowed(Exception):
    """The GitHub account signed in fine but is not on the allowlist."""


def _parse_allowlist(raw: Optional[str]) -> Optional[frozenset]:
    if raw is None or not raw.strip():
        return None
    return frozenset(x.strip().lower() for x in raw.split(",") if x.strip())


def _h(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _http_json(url: str, data: Optional[Dict[str, str]] = None, token: Optional[str] = None) -> Dict[str, Any]:
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, headers={"Accept": "application/json", "User-Agent": "audrex-mcp"})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode())


class Store:
    """Tiny SQLite key-value store with expiry, safe for a single process."""

    def __init__(self, path: str):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._lock = threading.Lock()
        with self._lock:
            self._db.execute("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL, exp REAL)")
            self._db.commit()

    def put(self, key: str, value: Dict[str, Any], ttl: Optional[float] = None) -> None:
        exp = time.time() + ttl if ttl else None
        with self._lock:
            self._db.execute("REPLACE INTO kv (k, v, exp) VALUES (?, ?, ?)", (key, json.dumps(value), exp))
            self._db.commit()

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._db.execute("SELECT v, exp FROM kv WHERE k = ?", (key,)).fetchone()
        if not row:
            return None
        if row[1] is not None and row[1] < time.time():
            self.delete(key)
            return None
        return json.loads(row[0])

    def delete(self, key: str) -> None:
        with self._lock:
            self._db.execute("DELETE FROM kv WHERE k = ?", (key,))
            self._db.commit()

    def purge_expired(self) -> None:
        with self._lock:
            self._db.execute("DELETE FROM kv WHERE exp IS NOT NULL AND exp < ?", (time.time(),))
            self._db.commit()


class GitHubAppAuthProvider:
    """OAuthAuthorizationServerProvider that delegates login to a GitHub App."""

    def __init__(self, public_url: str, client_id: str, client_secret: str, app_slug: str, secret_key: str, db_path: str,
                 allowed_users: Optional[frozenset] = None):
        self.public_url = public_url.rstrip("/")
        self.gh_client_id = client_id
        self._gh_client_secret = client_secret
        self.app_slug = app_slug
        self._fernet = Fernet(secret_key.encode())
        self.allowed_users = allowed_users
        self.store = Store(db_path)
        self.store.purge_expired()

    @classmethod
    def from_env(cls) -> "GitHubAppAuthProvider":
        missing = [k for k in ("AUDREX_MCP_PUBLIC_URL", "GITHUB_APP_CLIENT_ID", "GITHUB_APP_CLIENT_SECRET",
                               "GITHUB_APP_SLUG", "AUDREX_MCP_SECRET_KEY") if not os.environ.get(k)]
        if missing:
            raise SystemExit(f"GitHub sign-in is enabled but these settings are missing: {', '.join(missing)}")
        return cls(
            public_url=os.environ["AUDREX_MCP_PUBLIC_URL"],
            client_id=os.environ["GITHUB_APP_CLIENT_ID"],
            client_secret=os.environ["GITHUB_APP_CLIENT_SECRET"],
            app_slug=os.environ["GITHUB_APP_SLUG"],
            secret_key=os.environ["AUDREX_MCP_SECRET_KEY"],
            db_path=os.environ.get("AUDREX_MCP_DB", "/data/auth.sqlite"),
            allowed_users=_parse_allowlist(os.environ.get("AUDREX_MCP_ALLOWED_USERS")),
        )

    def is_allowed(self, login: Optional[str]) -> bool:
        if self.allowed_users is None:
            return True
        return bool(login) and login.lower() in self.allowed_users

    @property
    def callback_url(self) -> str:
        return f"{self.public_url}/github/callback"

    @property
    def install_url(self) -> str:
        return f"https://github.com/apps/{self.app_slug}/installations/new"

    # ── client registration ──────────────────────────────────────────────
    async def get_client(self, client_id: str) -> Optional[OAuthClientInformationFull]:
        data = self.store.get(f"client:{client_id}")
        return OAuthClientInformationFull.model_validate(data) if data else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        self.store.put(f"client:{client_info.client_id}", json.loads(client_info.model_dump_json()))

    # ── authorization: hand off to GitHub ─────────────────────────────────
    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        state = secrets.token_urlsafe(32)
        self.store.put(f"pending:{state}", {"client_id": client.client_id, "params": json.loads(params.model_dump_json())}, PENDING_TTL)
        query = urllib.parse.urlencode({"client_id": self.gh_client_id, "redirect_uri": self.callback_url, "state": state})
        return f"https://github.com/login/oauth/authorize?{query}"

    async def handle_github_callback(self, code: str, state: str) -> str:
        """Finish the GitHub login and return the MCP client's redirect URL with our code."""
        pending = self.store.get(f"pending:{state}")
        if not pending:
            raise AuthorizeError("invalid_request", "Sign-in expired. Start again from your MCP client.")
        self.store.delete(f"pending:{state}")
        params = AuthorizationParams.model_validate(pending["params"])
        tok = _http_json("https://github.com/login/oauth/access_token", {
            "client_id": self.gh_client_id, "client_secret": self._gh_client_secret,
            "code": code, "redirect_uri": self.callback_url,
        })
        if "access_token" not in tok:
            raise AuthorizeError("access_denied", "GitHub did not complete the sign-in.")
        user = _http_json("https://api.github.com/user", token=tok["access_token"])
        if not self.is_allowed(user.get("login")):
            raise NotAllowed(user.get("login", ""))
        subject = f"github:{user['id']}"
        self._save_github_tokens(subject, user.get("login", ""), tok)

        our_code = secrets.token_urlsafe(32)
        auth_code = AuthorizationCode(
            code=our_code, scopes=params.scopes or [SCOPE], expires_at=time.time() + CODE_TTL,
            client_id=pending["client_id"], code_challenge=params.code_challenge,
            redirect_uri=params.redirect_uri, redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            resource=params.resource, subject=subject,
        )
        self.store.put(f"code:{_h(our_code)}", json.loads(auth_code.model_dump_json()), CODE_TTL)
        return construct_redirect_uri(str(params.redirect_uri), code=our_code, state=params.state)

    # ── codes and tokens we issue ─────────────────────────────────────────
    async def load_authorization_code(self, client: OAuthClientInformationFull, authorization_code: str) -> Optional[AuthorizationCode]:
        data = self.store.get(f"code:{_h(authorization_code)}")
        if not data or data["client_id"] != client.client_id:
            return None
        return AuthorizationCode.model_validate(data)

    def _issue(self, client_id: str, scopes, subject: Optional[str], resource: Optional[str]) -> OAuthToken:
        access, refresh = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        now = int(time.time())
        at = AccessToken(token=access, client_id=client_id, scopes=list(scopes), expires_at=now + ACCESS_TTL,
                         resource=resource, subject=subject)
        rt = RefreshToken(token=refresh, client_id=client_id, scopes=list(scopes), expires_at=now + REFRESH_TTL,
                          resource=resource, subject=subject)
        # Store only hashes as keys; the token values themselves are not needed after issuing.
        self.store.put(f"access:{_h(access)}", json.loads(at.model_copy(update={"token": _h(access)}).model_dump_json()), ACCESS_TTL)
        self.store.put(f"refresh:{_h(refresh)}", json.loads(rt.model_copy(update={"token": _h(refresh)}).model_dump_json()), REFRESH_TTL)
        return OAuthToken(access_token=access, token_type="Bearer", expires_in=ACCESS_TTL,
                          refresh_token=refresh, scope=" ".join(scopes))

    async def exchange_authorization_code(self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode) -> OAuthToken:
        self.store.delete(f"code:{_h(authorization_code.code)}")
        return self._issue(client.client_id, authorization_code.scopes, authorization_code.subject, authorization_code.resource)

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> Optional[RefreshToken]:
        data = self.store.get(f"refresh:{_h(refresh_token)}")
        if not data or data["client_id"] != client.client_id:
            return None
        if self.allowed_users is not None and not self.is_allowed(self.github_login(data.get("subject"))):
            return None
        return RefreshToken.model_validate({**data, "token": refresh_token})

    async def exchange_refresh_token(self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes) -> OAuthToken:
        self.store.delete(f"refresh:{_h(refresh_token.token)}")  # rotate
        return self._issue(client.client_id, scopes or refresh_token.scopes, refresh_token.subject, refresh_token.resource)

    async def load_access_token(self, token: str) -> Optional[AccessToken]:
        data = self.store.get(f"access:{_h(token)}")
        if not data:
            return None
        if self.allowed_users is not None and not self.is_allowed(self.github_login(data.get("subject"))):
            return None
        return AccessToken.model_validate({**data, "token": token})

    async def revoke_token(self, token) -> None:
        self.store.delete(f"access:{_h(token.token)}")
        self.store.delete(f"refresh:{_h(token.token)}")

    # ── the user's GitHub token, encrypted at rest ───────────────────────
    def _save_github_tokens(self, subject: str, login: str, tok: Dict[str, Any]) -> None:
        now = time.time()
        record = {
            "login": login,
            "access": self._fernet.encrypt(tok["access_token"].encode()).decode(),
            "access_exp": now + int(tok.get("expires_in", 8 * 3600)),
        }
        if tok.get("refresh_token"):
            record["refresh"] = self._fernet.encrypt(tok["refresh_token"].encode()).decode()
        self.store.put(f"gh:{subject}", record)

    def github_token(self, subject: Optional[str]) -> Optional[str]:
        """Return a valid GitHub user token for a signed-in subject, refreshing it when needed."""
        if not subject:
            return None
        rec = self.store.get(f"gh:{subject}")
        if not rec:
            return None
        if rec["access_exp"] - 60 > time.time() or "refresh" not in rec:
            return self._fernet.decrypt(rec["access"].encode()).decode()
        refresh = self._fernet.decrypt(rec["refresh"].encode()).decode()
        tok = _http_json("https://github.com/login/oauth/access_token", {
            "client_id": self.gh_client_id, "client_secret": self._gh_client_secret,
            "grant_type": "refresh_token", "refresh_token": refresh,
        })
        if "access_token" not in tok:
            self.store.delete(f"gh:{subject}")
            return None
        self._save_github_tokens(subject, rec.get("login", ""), tok)
        return tok["access_token"]

    def github_login(self, subject: Optional[str]) -> Optional[str]:
        rec = self.store.get(f"gh:{subject}") if subject else None
        return rec.get("login") if rec else None

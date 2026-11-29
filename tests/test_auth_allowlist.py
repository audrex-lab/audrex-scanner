"""Allowlist for the hosted connector's GitHub sign-in. Needs the [mcp] extra (Python 3.10+)."""
import asyncio

import pytest

pytest.importorskip("mcp")
pytest.importorskip("cryptography")

from cryptography.fernet import Fernet  # noqa: E402

import audrex_scanner.auth_github as ag  # noqa: E402
from mcp.server.auth.provider import AuthorizationParams  # noqa: E402
from mcp.shared.auth import OAuthClientInformationFull  # noqa: E402


def _provider(tmp_path, allowed):
    return ag.GitHubAppAuthProvider(
        public_url="https://mcp.example", client_id="Iv1.test", client_secret="s", app_slug="t",
        secret_key=Fernet.generate_key().decode(), db_path=str(tmp_path / "a.sqlite"),
        allowed_users=ag._parse_allowlist(allowed),
    )


def _fake_github(login):
    def fake(url, data=None, token=None):
        if url.endswith("/login/oauth/access_token"):
            return {"access_token": "ghu_x", "expires_in": 28800, "refresh_token": "ghr_x"}
        if url.endswith("/user"):
            return {"id": 7, "login": login}
        raise AssertionError(url)
    return fake


def _sign_in(p, monkeypatch, login):
    monkeypatch.setattr(ag, "_http_json", _fake_github(login))
    client = OAuthClientInformationFull(client_id="c1", redirect_uris=["https://claude.ai/cb"])

    async def go():
        await p.register_client(client)
        url = await p.authorize(client, AuthorizationParams(
            state="s", scopes=["audrex"], code_challenge="x" * 43,
            redirect_uri="https://claude.ai/cb", redirect_uri_provided_explicitly=True))
        state = url.split("state=")[1]
        return await p.handle_github_callback("gh-code", state)
    return asyncio.run(go())


def test_parse_allowlist():
    assert ag._parse_allowlist(None) is None
    assert ag._parse_allowlist("  ") is None
    assert ag._parse_allowlist("Alice, bob ,") == frozenset({"alice", "bob"})


def test_allowed_user_signs_in_case_insensitively(tmp_path, monkeypatch):
    p = _provider(tmp_path, "Octo")
    assert _sign_in(p, monkeypatch, "octo").startswith("https://claude.ai/cb?code=")


def test_other_user_is_refused_and_nothing_stored(tmp_path, monkeypatch):
    p = _provider(tmp_path, "alice")
    with pytest.raises(ag.NotAllowed):
        _sign_in(p, monkeypatch, "mallory")
    assert p.store.get("gh:github:7") is None


def test_no_allowlist_means_open(tmp_path, monkeypatch):
    p = _provider(tmp_path, None)
    assert "code=" in _sign_in(p, monkeypatch, "anyone")


def test_removing_a_user_revokes_existing_sessions(tmp_path, monkeypatch):
    p = _provider(tmp_path, "octo")
    _sign_in(p, monkeypatch, "octo")
    tok = p._issue("c1", ["audrex"], "github:7", None)
    assert asyncio.run(p.load_access_token(tok.access_token)) is not None
    p.allowed_users = ag._parse_allowlist("someone-else")
    assert asyncio.run(p.load_access_token(tok.access_token)) is None
    client = OAuthClientInformationFull(client_id="c1", redirect_uris=["https://claude.ai/cb"])
    assert asyncio.run(p.load_refresh_token(client, tok.refresh_token)) is None

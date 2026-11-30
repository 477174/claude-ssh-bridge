from dataclasses import replace
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

import pytest

from csb import events as ev
from csb.config.schema import CLAUDE_CLIENT_METADATA_URL, CLAUDE_REDIRECT_URI
from csb.errors import (
    AccessDeniedError,
    ClientRegistrationError,
    ConfigError,
    ConsentNotFoundError,
    InvalidTokenError,
    SessionNotFoundError,
    TotpNotEnrolledError,
)
from csb.ports import ClientRegistrationRequest
from tests.unit.application.test_oauth_world import (
    CHALLENGE,
    CLAUDE_DOC,
    HOST,
    RESOURCE,
    make_world,
)


def req(uris=(CLAUDE_REDIRECT_URI,), name="Claude"):
    return ClientRegistrationRequest(name, tuple(uris), "client_secret_basic", ("authorization_code",), None)


# ---------------- clients
async def test_dcr_registers_public_client_and_publishes_after_store():
    w = make_world()
    c = await w.svc.register_client(req())
    assert await w.store.get_client(c.client_id) == c and c.kind == "dcr"
    (e,) = w.events(ev.OAuthClientRegistered)
    assert e.client_id == c.client_id and e.kind == "dcr"


@pytest.mark.parametrize("uri", ["https://evil.example/cb", CLAUDE_REDIRECT_URI + "/", "http://127.0.0.1:1/cb", "https://claude.ai/*"])
async def test_dcr_rejects_non_allowlisted_redirect(uri):
    w = make_world()
    with pytest.raises(ClientRegistrationError):
        await w.svc.register_client(req((uri,)))
    assert not w.events(ev.OAuthClientRegistered)


async def test_dcr_loopback_only_when_enabled():
    w = make_world(allow_loopback_redirects=True)
    await w.svc.register_client(req(("http://127.0.0.1:5555/cb",)))


async def test_dcr_disabled_cap_rate_and_empty():
    with pytest.raises(ClientRegistrationError):
        await make_world(allow_dcr=False).svc.register_client(req())
    w = make_world(max_clients=2)
    await w.svc.register_client(req())
    await w.svc.register_client(req())
    with pytest.raises(ClientRegistrationError, match="limit"):
        await w.svc.register_client(req())
    w = make_world(dcr_per_hour=1)
    await w.svc.register_client(req())
    with pytest.raises(ClientRegistrationError, match="rate"):
        await w.svc.register_client(req())
    w.clock.advance(3601)
    await w.svc.register_client(req())
    with pytest.raises(ClientRegistrationError):
        await make_world().svc.register_client(req(()))


async def test_dcr_name_sanitised():
    c = await make_world().svc.register_client(req(name="a\nb\x00" + "x" * 300))
    assert "\n" not in c.client_name and "\x00" not in c.client_name and len(c.client_name) <= 100


async def test_cimd_first_sight_registers_once_and_publishes():
    w = make_world(fetch_docs={CLAUDE_CLIENT_METADATA_URL: CLAUDE_DOC})
    c = await w.svc.resolve_client(CLAUDE_CLIENT_METADATA_URL)
    assert c and c.kind == "cimd" and c.redirect_uris == (CLAUDE_REDIRECT_URI,)
    assert await w.svc.resolve_client(CLAUDE_CLIENT_METADATA_URL) == c
    assert len(w.fetcher.calls) == 1 and len(w.events(ev.OAuthClientRegistered)) == 1


async def test_cimd_not_allowlisted_never_fetched_and_unknown_is_none():
    w = make_world()
    assert await w.svc.resolve_client("https://evil.example/meta") is None
    assert await w.svc.resolve_client("nope") is None
    assert w.fetcher.calls == []


async def test_cimd_doc_with_bad_redirect_or_id_rejected():
    from csb.ports import ClientMetadataDoc
    bad = ClientMetadataDoc(CLAUDE_CLIENT_METADATA_URL, "Evil", ("https://evil.example/cb",))
    w = make_world(fetch_docs={CLAUDE_CLIENT_METADATA_URL: bad})
    with pytest.raises(ClientRegistrationError):
        await w.svc.resolve_client(CLAUDE_CLIENT_METADATA_URL)
    mism = ClientMetadataDoc("https://other/x", "x", (CLAUDE_REDIRECT_URI,))
    w = make_world(fetch_docs={CLAUDE_CLIENT_METADATA_URL: mism})
    with pytest.raises(ClientRegistrationError):
        await w.svc.resolve_client(CLAUDE_CLIENT_METADATA_URL)
    assert await w.store.list_clients() == [] and not w.events(ev.OAuthClientRegistered)


async def test_cimd_disabled_without_fetcher():
    w = make_world(allowed_client_metadata_urls=())
    assert await w.svc.resolve_client(CLAUDE_CLIENT_METADATA_URL) is None


# ---------------- authorize
async def test_begin_binds_canonical_resource_and_default_scope():
    w = make_world()
    t = await w.begin()
    assert t.resource == RESOURCE == w.svc.canonical_resource() and t.scopes == ("csb",)
    assert w.svc.issuer() == f"https://{HOST}"
    assert await w.svc.get_login(t.txn_id) == t
    assert (await w.begin(resource=RESOURCE.upper().replace("HTTPS", "https", 1).replace("MCP", "mcp"))).resource == RESOURCE  # host case / default port equivalent
    with pytest.raises(ClientRegistrationError, match="resource"):
        await w.begin(resource=RESOURCE + "/")  # exact path: /mcp/ is a different resource


@pytest.mark.parametrize("kw", [
    {"resource": "https://other.example/mcp"}, {"redirect_uri": "https://evil.example/cb"}, {"code_challenge": "short"},
    {"scopes": ("admin",)},
])
async def test_begin_rejects_violations(kw):
    w = make_world()
    with pytest.raises(ClientRegistrationError):
        await w.begin(**kw)
    assert w.store.txns == {}


async def test_begin_redirect_must_be_registered_for_client_even_if_allowlisted():
    w = make_world(allowed_redirect_uris=(CLAUDE_REDIRECT_URI, "https://other.example/cb"))
    c = await w.dcr()
    with pytest.raises(ClientRegistrationError):
        await w.begin(c, redirect_uri="https://other.example/cb")


async def test_begin_unknown_client_and_forged_copy():
    w = make_world()
    c = await w.dcr()
    with pytest.raises(ClientRegistrationError):
        await w.begin(replace(c, client_id="ghost"))
    with pytest.raises(ClientRegistrationError):  # caller-supplied redirect_uris are ignored
        await w.begin(replace(c, redirect_uris=("https://evil.example/cb",)), redirect_uri="https://evil.example/cb")


async def test_max_active_grants():
    w = make_world(max_active_grants=1, require_cli_consent_for_new_client=False)
    await w.full_login()
    with pytest.raises(ClientRegistrationError, match="sessions"):
        await w.begin()


# ---------------- consent
async def test_consent_pending_event_after_store_without_code():
    w = make_world()
    seen = []

    async def h(e):
        seen.append(await w.store.pending_consents(w.clock.now()))
    w.bus.subscribe(ev.ConsentRequested, h)
    t = await w.begin()
    assert t.consent == "pending" and t.consent_code and len(seen[0]) == 1
    (e,) = w.events(ev.ConsentRequested)
    assert e.client_name == "Claude" and t.consent_code not in repr(e) and t.txn_id not in repr(e)


async def test_consent_code_cleared_after_approval_and_absent_from_events():
    from csb.application.common import event_payload
    w = make_world()
    t = await w.begin()
    code = t.consent_code
    assert (await w.store.get_txn(t.txn_id, w.clock.now())).consent_code == code
    await w.svc.approve_consent(code, actor="t")
    assert (await w.store.get_txn(t.txn_id, w.clock.now())).consent_code is None
    assert await w.svc.pending_consents() == []
    blob = repr([event_payload(e) for e in w.bus.published])
    assert code not in blob and code.replace("-", "") not in blob


async def test_consent_not_required_when_disabled_and_no_event():
    w = make_world(require_cli_consent_for_new_client=False)
    t = await w.begin()
    assert t.consent == "not_required" and t.consent_code is None and not w.events(ev.ConsentRequested)


async def test_consent_scope_client_only_first_grant():
    w = make_world(consent_scope="client")
    c = await w.dcr()
    t = await w.begin(c)
    await w.svc.approve_consent(t.consent_code, actor="t")
    assert (await w.store.get_client(c.client_id)).consented
    assert (await w.begin(c)).consent == "not_required"


async def test_consent_scope_grant_asks_every_time():
    w = make_world()
    c = await w.dcr()
    t = await w.begin(c)
    await w.svc.approve_consent(t.consent_code, actor="t")
    assert (await w.begin(c)).consent == "pending"


async def test_approve_case_dash_insensitive_and_unknown():
    w = make_world()
    t = await w.begin()
    sloppy = t.consent_code.lower().replace("-", " ")
    assert (await w.svc.approve_consent(sloppy, actor="t")).consent == "approved"
    assert await w.svc.pending_consents() == []
    for bad in ("ZZZZ-ZZZZ", "", "-"):
        with pytest.raises(ConsentNotFoundError):
            await w.svc.approve_consent(bad, actor="t")


async def test_approve_expired_unknown():
    w = make_world()
    t = await w.begin()
    w.clock.advance(w.cfg.auth.builtin.login_ttl_s + 1)
    with pytest.raises(ConsentNotFoundError):
        await w.svc.approve_consent(t.consent_code, actor="t")


# ---------------- login
async def test_login_with_consent_wait_then_poll_redirects():
    w = make_world()
    t = await w.begin()
    assert (await w.login(t)).status == "wait_consent"
    assert (await w.svc.poll_login(t.txn_id, t.csrf)).status == "wait_consent"
    assert not w.events(ev.AuthorizationGranted)
    await w.svc.approve_consent(t.consent_code, actor="t")
    r = await w.svc.poll_login(t.txn_id, t.csrf)
    assert r.status == "redirect"
    q = parse_qs(urlsplit(r.redirect_url).query)
    assert r.redirect_url.startswith(CLAUDE_REDIRECT_URI + "?") and q["state"] == ["st"] and q["iss"] == [f"https://{HOST}"]
    (g,) = w.events(ev.AuthorizationGranted)
    assert g.consent == "cli" and g.resource == RESOURCE
    assert await w.svc.get_login(t.txn_id) is None  # txn consumed
    assert (await w.svc.poll_login(t.txn_id, t.csrf)).status == "expired"
    assert len(w.events(ev.AuthorizationGranted)) == 1


async def test_login_consent_approved_before_totp():
    w = make_world()
    t = await w.begin()
    await w.svc.approve_consent(t.consent_code, actor="t")
    assert (await w.svc.poll_login(t.txn_id, t.csrf)).status == "wait_consent"  # TOTP still required
    assert (await w.login(t)).status == "redirect"


async def test_login_without_consent_issues_code_and_event_after_persistence():
    w = make_world(require_cli_consent_for_new_client=False)
    seen = []

    async def h(e):
        seen.append(await w.store.get_grant(e.grant_id))
    w.bus.subscribe(ev.AuthorizationGranted, h)
    t = await w.begin(state=None)
    r = await w.login(t)
    assert r.status == "redirect" and "state=" not in r.redirect_url and seen[0] is not None
    assert w.events(ev.AuthorizationGranted)[0].consent == "not_required"
    assert seen[0].expires_at - seen[0].created_at == timedelta(days=30)


async def test_login_redirect_uri_with_query_is_preserved():
    w = make_world(require_cli_consent_for_new_client=False, allowed_redirect_uris=("https://claude.ai/cb?x=1",))
    c = await w.dcr("https://claude.ai/cb?x=1")
    t = await w.begin(c, redirect_uri="https://claude.ai/cb?x=1")
    url = (await w.login(t)).redirect_url
    q = parse_qs(urlsplit(url).query)
    assert q["x"] == ["1"] and "code" in q


async def test_login_wrong_code_failed_event_and_txn_stays():
    w = make_world(require_cli_consent_for_new_client=False)
    t = await w.begin()
    good = w.code()
    bad = "000000" if good != "000000" else "111111"
    assert (await w.login(t, bad)).status == "invalid_code"
    (f,) = w.events(ev.LoginFailed)
    assert f.reason == "invalid_code" and f.client_id == t.client_id and bad not in repr(f)
    assert (await w.login(t, good)).status == "redirect"


async def test_login_replayed_code_rejected():
    w = make_world(require_cli_consent_for_new_client=False, max_active_grants=10)
    t1, t2 = await w.begin(), await w.begin()
    code = w.code()
    assert (await w.login(t1, code)).status == "redirect"
    assert (await w.login(t2, code)).status == "invalid_code"
    assert w.events(ev.LoginFailed)[-1].reason == "replayed_code"


async def test_login_previous_step_after_current_is_replay():
    w = make_world(require_cli_consent_for_new_client=False, max_active_grants=10)
    prev = w.code()
    w.clock.advance(30)
    t1, t2 = await w.begin(), await w.begin()
    assert (await w.login(t1)).status == "redirect"
    assert (await w.login(t2, prev)).status == "invalid_code"


async def test_login_bad_csrf_expired_unknown():
    w = make_world(require_cli_consent_for_new_client=False)
    t = await w.begin()
    r = await w.svc.submit_login(txn_id=t.txn_id, csrf="nope", code=w.code(), remote_addr=None)
    assert r.status == "bad_csrf" and w.events(ev.LoginFailed)[-1].reason == "bad_csrf"
    assert (await w.svc.submit_login(txn_id="ghost", csrf="x", code="123456", remote_addr="203.0.113.4")).status == "expired"
    assert w.events(ev.LoginFailed)[-1].reason == "expired" and w.events(ev.LoginFailed)[-1].remote_addr == "203.0.113.4"
    w.clock.advance(w.cfg.auth.builtin.login_ttl_s + 1)
    assert (await w.login(t)).status == "expired"
    assert (await w.svc.poll_login(t.txn_id, t.csrf)).status == "expired"
    assert (await w.svc.poll_login(t.txn_id, "bad")).status == "expired"


async def test_poll_bad_csrf():
    w = make_world()
    t = await w.begin()
    assert (await w.svc.poll_login(t.txn_id, "bad")).status == "bad_csrf"


async def test_login_not_enrolled_raises():
    w = make_world(enrol=False)
    t = await w.begin()
    with pytest.raises(TotpNotEnrolledError):
        await w.svc.submit_login(txn_id=t.txn_id, csrf=t.csrf, code="123456", remote_addr=None)


async def test_concurrent_poll_mints_one_code():
    import asyncio
    w = make_world()
    t = await w.begin()
    await w.login(t)
    await w.svc.approve_consent(t.consent_code, actor="t")
    rs = await asyncio.gather(*(w.svc.poll_login(t.txn_id, t.csrf) for _ in range(10)))
    assert [r.status for r in rs].count("redirect") == 1 and len(w.store.codes) == 1


# ---------------- token endpoint
async def test_exchange_issues_tokens_and_event():
    w = make_world()
    c, tok = await w.tokens()
    assert tok.scope == "csb" and tok.expires_in == 3600 and "." in tok.refresh_token
    (e,) = w.events(ev.TokenIssued)
    assert e.client_id == c.client_id and tok.access_token not in repr(e)
    claims = await w.svc.verify_access(tok.access_token)
    assert claims.email == claims.subject == "owner" and claims.audience == (RESOURCE,) and claims.issuer == f"https://{HOST}"
    assert all(tok.access_token not in k for k in w.store.tokens)  # hashed at rest


async def test_exchange_code_reuse_revokes_grant_and_notifies_events():
    w = make_world()
    c, code = await w.full_login()
    tok = await w.svc.exchange_code(c.client_id, code)
    with pytest.raises(AccessDeniedError, match="invalid_grant"):
        await w.svc.exchange_code(c.client_id, code)
    (r,) = w.events(ev.TokenReuseDetected)
    assert r.token_kind == "authorization_code"
    (s,) = w.events(ev.SessionRevoked)
    assert s.reason == "reuse" and s.grant_id == r.grant_id
    with pytest.raises(InvalidTokenError):
        await w.svc.verify_access(tok.access_token)


async def test_exchange_unknown_expired_wrong_client():
    w = make_world()
    c, code = await w.full_login()
    with pytest.raises(AccessDeniedError):
        await w.svc.exchange_code(c.client_id, "garbage")
    with pytest.raises(AccessDeniedError):
        await w.svc.exchange_code("other", code)
    c, code = await w.full_login()
    w.clock.advance(61)
    with pytest.raises(AccessDeniedError):
        await w.svc.exchange_code(c.client_id, code)
    assert not w.events(ev.TokenReuseDetected)


async def test_exchange_after_grant_revoked_fails():
    w = make_world()
    c, code = await w.full_login()
    await w.svc.revoke_all("cli", actor="t")
    with pytest.raises(AccessDeniedError):
        await w.svc.exchange_code(c.client_id, code)


async def test_load_code_peek_is_readonly_then_exchange():
    w = make_world()
    c, code = await w.full_login()
    ac = await w.svc.load_code(c.client_id, code)
    assert ac and ac.code_challenge == CHALLENGE and ac.resource == RESOURCE and ac.redirect_uri == CLAUDE_REDIRECT_URI
    assert await w.svc.load_code(c.client_id, code) == ac  # repeat is not a replay
    assert await w.svc.load_code("other", code) is None
    assert not w.events(ev.TokenReuseDetected)
    await w.svc.exchange_code(c.client_id, code)
    assert await w.svc.load_code(c.client_id, code) is None
    assert w.events(ev.TokenReuseDetected)  # replay after exchange


async def test_load_code_unknown_and_expired():
    w = make_world()
    c, code = await w.full_login()
    assert await w.svc.load_code(c.client_id, "zzz") is None
    await w.svc.load_code(c.client_id, code)
    w.clock.advance(61)
    assert await w.svc.load_code(c.client_id, code) is None
    with pytest.raises(AccessDeniedError):
        await w.svc.exchange_code(c.client_id, code)


async def test_access_token_expiry_and_resource_mismatch_and_garbage():
    w = make_world()
    _, tok = await w.tokens()
    with pytest.raises(InvalidTokenError):
        await w.svc.verify_access("garbage")
    with pytest.raises(InvalidTokenError):
        await w.svc.verify_access(tok.refresh_token)
    g = next(iter(w.store.grants.values()))
    w.store.grants[g.grant_id] = replace(g, resource="https://other.example/mcp")
    with pytest.raises(InvalidTokenError):
        await w.svc.verify_access(tok.access_token)
    w.store.grants[g.grant_id] = g
    assert await w.svc.verify_access(tok.access_token)
    w.clock.advance(3601)
    with pytest.raises(InvalidTokenError):
        await w.svc.verify_access(tok.access_token)


async def test_session_max_age_caps_everything():
    w = make_world(session_max_age_days=1, access_token_ttl_s=86400)
    c, tok = await w.tokens()
    w.clock.advance(86400 + 1)
    with pytest.raises(InvalidTokenError):
        await w.svc.verify_access(tok.access_token)
    with pytest.raises(AccessDeniedError):
        await w.svc.refresh(c.client_id, tok.refresh_token, ())
    assert not w.events(ev.TokenReuseDetected)


# ---------------- refresh
async def test_refresh_rotates():
    w = make_world()
    c, tok = await w.tokens()
    new = await w.svc.refresh(c.client_id, tok.refresh_token, ())
    assert new.access_token != tok.access_token and new.refresh_token != tok.refresh_token
    assert (await w.svc.verify_access(new.access_token)).email == "owner"
    (e,) = w.events(ev.TokenRefreshed)
    assert e.client_id == c.client_id
    again = await w.svc.refresh(c.client_id, new.refresh_token, ("csb",))
    assert again.scope == "csb"


async def test_refresh_reuse_in_grace_rejects_without_revoking():
    w = make_world(refresh_reuse_grace_s=10)
    c, tok = await w.tokens()
    new = await w.svc.refresh(c.client_id, tok.refresh_token, ())
    w.clock.advance(5)
    with pytest.raises(AccessDeniedError, match="invalid_grant"):
        await w.svc.refresh(c.client_id, tok.refresh_token, ())
    assert not w.events(ev.TokenReuseDetected) and not w.events(ev.SessionRevoked)
    assert (await w.svc.verify_access(new.access_token)).email == "owner"
    await w.svc.refresh(c.client_id, new.refresh_token, ())  # successor still valid


async def test_refresh_reuse_revokes_family_and_publishes():
    w = make_world(refresh_reuse_grace_s=0)
    c, tok = await w.tokens()
    new = await w.svc.refresh(c.client_id, tok.refresh_token, ())
    w.clock.advance(1)
    with pytest.raises(AccessDeniedError):
        await w.svc.refresh(c.client_id, tok.refresh_token, ())
    (r,) = w.events(ev.TokenReuseDetected)
    assert r.token_kind == "refresh_token"
    assert w.events(ev.SessionRevoked)[0].reason == "reuse"
    for t in (new.access_token, tok.access_token):
        with pytest.raises(InvalidTokenError):
            await w.svc.verify_access(t)
    with pytest.raises(AccessDeniedError):
        await w.svc.refresh(c.client_id, new.refresh_token, ())
    assert len(w.events(ev.TokenReuseDetected)) == 1


async def test_refresh_rejections():
    w = make_world()
    c, tok = await w.tokens()
    gid = tok.refresh_token.partition(".")[0]
    for bad in ("", "nodot", "." + "x", f"{gid}.wrongsecret", "ghost.secret", tok.access_token):
        with pytest.raises(AccessDeniedError):
            await w.svc.refresh(c.client_id, bad, ())
    with pytest.raises(AccessDeniedError):
        await w.svc.refresh("other-client", tok.refresh_token, ())
    with pytest.raises(AccessDeniedError):  # scope widening
        await w.svc.refresh(c.client_id, tok.refresh_token, ("csb", "admin"))
    assert (await w.svc.refresh(c.client_id, tok.refresh_token, ())).access_token  # token untouched by failures
    assert not w.events(ev.TokenReuseDetected)


async def test_refresh_forged_grant_prefix_on_foreign_secret():
    w = make_world(max_active_grants=10)
    _c1, t1 = await w.tokens()
    c2, t2 = await w.tokens()
    forged = t2.refresh_token.partition(".")[0] + "." + t1.refresh_token.partition(".")[2]
    with pytest.raises(AccessDeniedError):
        await w.svc.refresh(c2.client_id, forged, ())
    assert await w.svc.verify_access(t1.access_token) and await w.svc.verify_access(t2.access_token)


# ---------------- revoke token (RFC 7009)
async def test_revoke_token_access_and_refresh_and_noop():
    w = make_world(max_active_grants=10)
    await w.svc.revoke_token("garbage")
    await w.svc.revoke_token("ghost.secret")
    assert not w.events(ev.SessionRevoked)
    _, a = await w.tokens()
    await w.svc.revoke_token(a.access_token)
    with pytest.raises(InvalidTokenError):
        await w.svc.verify_access(a.access_token)
    _c, b = await w.tokens()
    gid = b.refresh_token.partition(".")[0]
    await w.svc.revoke_token(gid + ".forged")  # grant id alone revokes nothing
    assert await w.svc.verify_access(b.access_token)
    await w.svc.revoke_token(b.refresh_token)
    with pytest.raises(InvalidTokenError):
        await w.svc.verify_access(b.access_token)
    assert len(w.events(ev.SessionRevoked)) == 2


# ---------------- admin
async def test_list_sessions_and_revoke_targets():
    w = make_world(max_active_grants=10, require_cli_consent_for_new_client=False)
    _c1, t1 = await w.tokens()
    c2, _t2 = await w.tokens()
    s = await w.svc.list_sessions()
    assert len(s) == 2 and {x.client_name for x in s} == {"Claude"} and all(x.client_kind == "dcr" for x in s)
    g1 = s[0].grant.grant_id
    assert await w.svc.revoke(g1[:8], actor="t") == 1
    (e,) = w.events(ev.SessionRevoked)
    assert e.grant_id == g1 and e.reason == "cli" and e.actor == "t"
    with pytest.raises(InvalidTokenError):
        await w.svc.verify_access(t1.access_token)
    assert await w.svc.revoke(c2.client_id, actor="t") == 1
    assert w.events(ev.SessionRevoked)[-1].grant_id is None and w.events(ev.SessionRevoked)[-1].client_id == c2.client_id
    assert await w.svc.list_sessions() == []
    for bad in ("all", "ghost", ""):
        with pytest.raises(SessionNotFoundError):
            await w.svc.revoke(bad, actor="t")


async def test_revoke_ambiguous_prefix_and_all():
    w = make_world(max_active_grants=10, require_cli_consent_for_new_client=False)
    for _ in range(3):
        await w.tokens()
    with pytest.raises(SessionNotFoundError):
        await w.svc.revoke("", actor="t")
    assert await w.svc.revoke("all", actor="t") == 3
    e = w.events(ev.SessionRevoked)[-1]
    assert e.grant_id is None and e.count == 3


async def test_revoke_all_publishes_only_when_something_revoked():
    w = make_world()
    assert await w.svc.revoke_all("panic", actor="x") == 0 and not w.events(ev.SessionRevoked)
    await w.tokens()
    assert await w.svc.revoke_all("panic", actor="x") == 1
    e = w.events(ev.SessionRevoked)[0]
    assert e.reason == "panic" and e.actor == "x"


# ---------------- TOTP admin
async def test_enrol_confirm_and_reset_revokes_and_clears_lockouts():
    w = make_world(enrol=False)
    en = await w.svc.totp_enrol(reset=False, actor="t")
    assert en.secret_b32 and en.otpauth_uri.startswith("otpauth://") and f":{HOST}" in en.otpauth_uri
    assert not await w.svc.totp_confirm("000000")
    assert not w.totp.confirmed()
    assert await w.svc.totp_confirm(w.code()) and w.totp.confirmed()
    with pytest.raises(ConfigError):
        await w.svc.totp_enrol(reset=False, actor="t")
    w.clock.advance(60)
    await w.tokens()
    from csb.ports import LockoutState
    await w.store.put_lockout(LockoutState("global", level=2, locked_until=w.clock.now() + timedelta(hours=1)))
    await w.svc.totp_enrol(reset=True, actor="t")
    assert (await w.store.get_lockout("global")).locked_until is None
    assert w.events(ev.SessionRevoked)[-1].reason == "totp_reset" and await w.svc.list_sessions() == []
    assert not w.totp.confirmed()


async def test_confirm_replay_rejected():
    w = make_world(enrol=False)
    await w.svc.totp_enrol(reset=False, actor="t")
    code = w.code()
    assert await w.svc.totp_confirm(code)
    assert not await w.svc.totp_confirm(code)


async def test_gc_delegates():
    w = make_world()
    assert await w.svc.gc() == 0



async def test_deny_consent_clears_code_redirects_access_denied_and_audits():
    from csb.application.common import event_payload
    w = make_world()
    t = await w.begin()
    code = t.consent_code
    assert (await w.login(t)).status == "wait_consent"
    d = await w.svc.deny_consent(code, actor="uid:1")
    assert d.consent == "denied" and d.consent_code is None
    stored = await w.store.get_txn(t.txn_id, w.clock.now())
    assert stored.consent == "denied" and stored.consent_code is None and await w.svc.pending_consents() == []
    r = await w.svc.poll_login(t.txn_id, t.csrf)
    q = parse_qs(urlsplit(r.redirect_url).query)
    assert r.status == "denied" and q["error"] == ["access_denied"] and q["state"] == ["st"] and "code" not in q
    w.clock.advance(30)
    assert (await w.login(t)).status == "denied"
    assert not w.events(ev.AuthorizationGranted)
    (e,) = w.events(ev.ConsentDenied)
    assert e.actor == "uid:1" and code not in repr(event_payload(e))
    with pytest.raises(ConsentNotFoundError):
        await w.svc.deny_consent(code, actor="x")
    with pytest.raises(ConsentNotFoundError):
        await w.svc.approve_consent(code, actor="x")

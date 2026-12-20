"""Tool-level tests via FastMCP's in-memory client. Identity is injected by
monkeypatching get_access_token; Gmail and Google token endpoints are mocked."""

import json
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError
from starlette.testclient import TestClient

import surfski.server as srv
from surfski.server import create_app

from .fakes import StrictGmail

ALICE, BOB = "alice@example.com", "bob@example.com"


def FakeGmail(mailbox):
    """Discovery-validated fake Gmail service whose thread results are tagged by mailbox."""
    return StrictGmail({
        "users.threads.list": lambda **kw: {"threads": [{"id": f"{mailbox}-t1"}]},
        "users.threads.get": lambda **kw: {
            "id": kw["id"],
            "messages": [{"labelIds": ["INBOX"], "snippet": "hi",
                          "payload": {"headers": [{"name": "Subject", "value": f"from {mailbox}"}]}}],
        },
    })


@pytest.fixture
def who(monkeypatch):
    state = {"claims": {"email": ALICE, "email_verified": True}}
    monkeypatch.setattr(srv, "get_access_token", lambda: SimpleNamespace(claims=state["claims"]))
    return state


@pytest.fixture
def app(config, storage):
    def factory(owner, alias):
        return FakeGmail(storage.get_account(owner, alias).email)

    storage.upsert_account(ALICE, "work", "alice@work.com", "rt", "s")
    storage.upsert_account(ALICE, "personal", "alice@gmail.com", "rt", "s")
    storage.upsert_account(BOB, "work", "bob@work.com", "rt", "s")
    storage.upsert_account(BOB, "secret", "bob@secret.com", "rt", "s")
    return create_app(config, storage=storage, with_auth=False, service_factory=factory)


async def call(app, tool, **args):
    async with Client(app) as c:
        r = await c.call_tool(tool, args)
        return r.data if r.data is not None else r.structured_content


async def test_list_accounts_scoped(app, who):
    accts = await call(app, "list_accounts")
    assert {a["alias"] for a in accts} == {"work", "personal"}
    who["claims"] = {"email": BOB}
    accts = await call(app, "list_accounts")
    assert {a["alias"] for a in accts} == {"work", "secret"}


async def test_cross_owner_alias_rejected(app, who):
    with pytest.raises(ToolError, match="no linked account 'secret'"):
        await call(app, "get_thread", alias="secret", thread_id="t1")


async def test_same_alias_resolves_to_own_mailbox(app, who):
    r = await call(app, "get_thread", alias="work", thread_id="t1")
    assert r["messages"][0]["subject"] == "from alice@work.com"


async def test_search_all_accounts_only_own(app, who):
    r = await call(app, "search_all_accounts", query="x")
    assert set(r["results"]) == {"work", "personal"}
    subjects = {t["subject"] for v in r["results"].values() for t in v["threads"]}
    assert subjects == {"from alice@work.com", "from alice@gmail.com"}


async def test_search_all_accounts_partial_failure(config, storage, who):
    storage.upsert_account(ALICE, "good", "alice@good.com", "rt", "s")
    storage.upsert_account(ALICE, "bad", "alice@bad.com", "rt", "s")

    def factory(owner, alias):
        if alias == "bad":
            from google.auth.exceptions import RefreshError
            raise RefreshError("invalid_grant")
        return FakeGmail(alias)

    app = create_app(config, storage=storage, with_auth=False, service_factory=factory)
    r = await call(app, "search_all_accounts", query="x")
    assert "relink_account('bad')" in r["results"]["bad"]["error"]
    assert r["results"]["good"]["threads"]


@pytest.mark.parametrize("claims,msg", [
    ({"email": "mallory@example.com", "email_verified": True}, "not allowed"),
    ({"email": ALICE, "email_verified": "false"}, "not verified"),
    ({}, "no email"),
])
async def test_rejected_callers(app, who, claims, msg):
    who["claims"] = claims
    with pytest.raises(ToolError, match=msg):
        await call(app, "list_accounts")


async def test_string_true_email_verified_accepted(app, who):
    who["claims"] = {"email": "ALICE@example.com", "email_verified": "true"}
    assert await call(app, "list_accounts")


async def test_audit_has_no_bodies(app, who, storage):
    await call(app, "get_thread", alias="work", thread_id="t1")
    rows = storage.audit_rows(ALICE)
    assert rows[-1]["tool"] == "get_thread" and rows[-1]["ok"] == 1
    assert "hi" not in rows[-1]["detail"]


async def test_rate_limit(config, storage, who):
    from dataclasses import replace
    app = create_app(replace(config, rate_limit_per_minute=2), storage=storage, with_auth=False)
    await call(app, "list_accounts")
    await call(app, "list_accounts")
    with pytest.raises(ToolError, match="rate limit"):
        await call(app, "list_accounts")


# ---------------------------------------------------------------- linking flow


def google_mock(refresh_token="rt-new", profile="alice.work@corp.com"):
    seen = {}

    def handler(req: httpx.Request):
        if req.url.host == "oauth2.googleapis.com" and req.url.path == "/token":
            seen["token_form"] = parse_qs(req.content.decode())
            body = {"access_token": "at", "expires_in": 3600,
                    "scope": "https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/gmail.compose"}
            if refresh_token:
                body["refresh_token"] = refresh_token
            return httpx.Response(200, json=body)
        if req.url.path.endswith("/profile"):
            return httpx.Response(200, json={"emailAddress": profile})
        if req.url.path == "/revoke":
            seen["revoked"] = True
            return httpx.Response(200)
        return httpx.Response(404)

    return seen, (lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler)))


async def test_link_flow_end_to_end(config, storage, who):
    seen, http = google_mock()
    app = create_app(config, storage=storage, with_auth=False, http_factory=http)
    r = await call(app, "link_account", alias="corp")
    state = parse_qs(urlparse(r["url"]).query)["state"][0]

    web = TestClient(app.http_app())
    resp = web.get("/gmail/callback", params={"code": "c0de", "state": state})
    assert resp.status_code == 200 and "Linked" in resp.text and "alice.work@corp.com" in resp.text
    assert seen["token_form"]["code_verifier"][0]
    assert storage.get_refresh_token(ALICE, "corp") == "rt-new"
    row = [r for r in storage.audit_rows(ALICE) if r["tool"] == "gmail_callback"][-1]
    assert row["detail"] == "linked" and "@" not in row["detail"]

    # replay is rejected
    resp = web.get("/gmail/callback", params={"code": "c0de", "state": state})
    assert resp.status_code == 400

    # unlink revokes
    r = await call(app, "unlink_account", alias="corp")
    assert r == {"ok": True, "revoked_at_google": True} and seen["revoked"]
    assert not any(a.alias == "corp" for a in storage.list_accounts(ALICE))


async def test_link_without_refresh_token_rejected(config, storage, who):
    _, http = google_mock(refresh_token=None)
    app = create_app(config, storage=storage, with_auth=False, http_factory=http)
    r = await call(app, "link_account", alias="corp")
    state = parse_qs(urlparse(r["url"]).query)["state"][0]
    resp = TestClient(app.http_app()).get("/gmail/callback", params={"code": "c", "state": state})
    assert resp.status_code == 400 and "myaccount.google.com/permissions" in resp.text
    assert storage.list_accounts(ALICE) == []


def test_healthz(config, storage):
    app = create_app(config, storage=storage, with_auth=False)
    resp = TestClient(app.http_app()).get("/healthz")
    assert resp.status_code == 200 and resp.text == "ok"


def test_app_with_real_auth_builds(config, storage):
    """GoogleProvider + encrypted FileTree client storage construct without network."""
    app = create_app(config, storage=storage, with_auth=True)
    assert (config.data_dir / "oauth").is_dir()
    resp = TestClient(app.http_app()).get("/.well-known/oauth-authorization-server")
    assert resp.status_code == 200
    assert resp.json()["issuer"].startswith("http://localhost:8000")
    resp = TestClient(app.http_app()).post("/mcp", json={})
    assert resp.status_code == 401


async def test_rename_account_tool(app, who, storage):
    r = await call(app, "rename_account", old_alias="work", new_alias="job")
    assert r == {"ok": True, "alias": "job"}
    assert {a["alias"] for a in await call(app, "list_accounts")} == {"job", "personal"}
    r = await call(app, "get_thread", alias="job", thread_id="t1")
    assert r["messages"][0]["subject"] == "from alice@work.com"
    # cannot rename another owner's alias
    with pytest.raises(ToolError, match="no linked account 'secret'"):
        await call(app, "rename_account", old_alias="secret", new_alias="mine")


# -- search results explain themselves (#53)

def ListGmail(threads, captured=None):
    def get(**kw):
        if captured is not None:
            captured.append(kw)
        return threads[kw["id"]]
    return StrictGmail({
        "users.threads.list": lambda **kw: {"threads": [{"id": k} for k in threads]},
        "users.threads.get": get,
    })


def search_app(config, storage, per_alias):
    storage.upsert_account(ALICE, "work", "alice@work.com", "rt", "s")
    storage.upsert_account(ALICE, "personal", "alice@gmail.com", "rt", "s")
    storage.upsert_account(BOB, "secret", "bob@secret.com", "rt", "s")
    return create_app(config, storage=storage, with_auth=False,
                      service_factory=lambda owner, alias: per_alias(alias))


async def test_empty_search_explains_what_was_searched(config, storage, who):
    app = search_app(config, storage, lambda alias: ListGmail({}))
    r = await call(app, "search_threads", alias="work", query="from:carol")
    assert r["threads"] == [] and r["searched"] == [{"alias": "work", "email": "alice@work.com"}]
    note = r["note"]
    assert "No threads matched in 'work' (alice@work.com)" in note
    assert "Spam and Trash" in note and "in:anywhere" in note
    assert "personal" in note and "search_all_accounts" in note
    assert "secret" not in note  # another owner's mailbox is never named


@pytest.mark.parametrize("query", ["in:anywhere carol", "IN:SPAM", "label:trash x", "(in:trash OR in:inbox)"])
async def test_no_spam_trash_hint_when_the_query_covers_them(config, storage, who, query):
    app = search_app(config, storage, lambda alias: ListGmail({}))
    r = await call(app, "search_threads", alias="work", query=query)
    assert "Spam and Trash" not in r["note"]


@pytest.mark.parametrize("query,expected", [
    ("in:anywhere carol", True), ("IN:SPAM", True), ("label:trash x", True), ('in:"spam"', True),
    ("(in:trash OR in:inbox)", True), ("{in:spam in:trash}", True), ("from:bob in:trash", True),
    ("subject:in:spam", False), ("from:a-in:trash", False), ("spam trash", False),
    ("label:spam-reports", False), ("label:trash.old", False), ("label:Trash/2019", False),
    ("NOT in:spam", False), ("-in:trash", False), ("-{in:spam}", False), ("-(in:spam OR in:trash)", False),
    ('"in:trash"', False), ('subject:"in:anywhere"', False), ("-{x} in:spam", True),
])
def test_spam_trash_detection(query, expected):
    from surfski import gmail as g
    assert g.searches_spam_trash(query) is expected


async def test_naming_spam_trash_sets_include_spam_trash(config, storage, who):
    seen = []

    def per_alias(alias):
        def lst(**kw):
            seen.append(kw)
            return {}
        return StrictGmail({"users.threads.list": lst, "users.threads.get": lambda **kw: {}})

    app = search_app(config, storage, per_alias)
    await call(app, "search_threads", alias="work", query="in:trash invoice")
    await call(app, "search_threads", alias="work", query="invoice")
    assert seen[0]["includeSpamTrash"] is True and "includeSpamTrash" not in seen[1]


async def test_found_results_have_no_note_and_list_message_ids(config, storage, who):
    t = {"id": "t1", "messages": [{"id": "m1", "snippet": "hi", "payload": {"headers": []}},
                                  {"id": "m2", "snippet": "re", "payload": {"headers": []}}]}
    captured = []
    app = search_app(config, storage, lambda alias: ListGmail({"t1": t}, captured))
    r = await call(app, "search_threads", alias="work", query="x")
    assert "note" not in r and r["threads"][0]["message_ids"] == ["m1", "m2"]
    assert "attachments" not in r["threads"][0]
    assert captured[0]["format"] == "metadata"


async def test_include_attachments_lists_parts_per_message(config, storage, who):
    pdf = {"partId": "1", "mimeType": "application/pdf", "filename": "notice.pdf",
           "body": {"size": 1234, "attachmentId": "A1"}}
    hs = [{"name": "Subject", "value": "Notice"}, {"name": "From", "value": "court@x"},
          {"name": "Date", "value": "D1"}, {"name": "X-Other", "value": "y"}]
    t = {"id": "t1", "messages": [
        {"id": "m1", "snippet": "a", "payload": {"mimeType": "multipart/mixed", "headers": hs, "parts": [
            {"partId": "0", "mimeType": "text/plain", "body": {"size": 2, "data": "aGk"}}, pdf]}},
        {"id": "m2", "snippet": "b", "payload": {"mimeType": "text/plain", "headers": [], "body": {"size": 0}}},
    ]}
    captured = []
    app = search_app(config, storage, lambda alias: ListGmail({"t1": t}, captured))
    r = await call(app, "search_threads", alias="work", query="has:attachment", include_attachments=True)
    assert captured[0]["format"] == "full" and "metadataHeaders" not in captured[0]
    assert (r["threads"][0]["subject"], r["threads"][0]["from"]) == ("Notice", "court@x")
    assert r["threads"][0]["attachments"] == [{
        "message_id": "m1", "filename": "notice.pdf", "mime_type": "application/pdf",
        "size": 1234, "part_id": "1", "attachment_id": "A1"}]
    r = await call(app, "search_all_accounts", query="x", include_attachments=True)
    assert r["results"]["work"]["threads"][0]["attachments"][0]["filename"] == "notice.pdf"


async def test_search_all_accounts_explains_empty_and_failed(config, storage, who):
    from google.auth.exceptions import RefreshError

    def per_alias(alias):
        if alias == "personal":
            raise RefreshError("invalid_grant")
        return ListGmail({})

    app = search_app(config, storage, per_alias)
    r = await call(app, "search_all_accounts", query="from:carol")
    assert r["searched"] == [{"alias": "work", "email": "alice@work.com"}] and r["failed"] == ["personal"]
    assert "Spam and Trash" in r["results"]["work"]["note"]
    assert "relink_account('personal')" in r["results"]["personal"]["error"]
    assert "No threads matched in any of the 1 mailbox searched" in r["note"] and "personal" in r["note"]


async def test_search_all_accounts_when_every_mailbox_fails(config, storage, who):
    from google.auth.exceptions import RefreshError

    def per_alias(alias):
        raise RefreshError("invalid_grant")

    app = search_app(config, storage, per_alias)
    r = await call(app, "search_all_accounts", query="x")
    assert r["searched"] == [] and r["failed"] == ["personal", "work"]
    assert r["note"].startswith("None of your mailboxes could be searched")
    assert "No threads matched" not in r["note"] and "Spam" not in r["note"]


async def test_search_all_accounts_with_some_results_has_no_top_note(app, who):
    r = await call(app, "search_all_accounts", query="x")
    assert "note" not in r and "failed" not in r
    assert [s["alias"] for s in r["searched"]] == ["personal", "work"]


async def test_search_all_accounts_with_no_mailboxes(config, storage, who):
    app = create_app(config, storage=storage, with_auth=False, service_factory=lambda o, a: None)
    r = await call(app, "search_all_accounts", query="x")
    assert r["results"] == {} and "link_account" in r["note"]


async def test_empty_next_page_says_no_more(config, storage, who):
    app = search_app(config, storage, lambda alias: ListGmail({}))
    r = await call(app, "search_threads", alias="work", query="x", page_token="p2")
    assert r["note"].startswith("No more threads matched in 'work'")


async def test_only_mailbox_note_names_no_others(config, storage, who):
    storage.upsert_account(ALICE, "solo", "alice@solo.com", "rt", "s")
    app = create_app(config, storage=storage, with_auth=False, service_factory=lambda o, a: ListGmail({}))
    r = await call(app, "search_threads", alias="solo", query="x")
    assert "other linked mailboxes" not in r["note"]


async def test_empty_page_with_more_pages_has_no_note(config, storage, who):
    app = search_app(config, storage, lambda alias: StrictGmail({
        "users.threads.list": lambda **kw: {"nextPageToken": "p3"}, "users.threads.get": lambda **kw: {}}))
    r = await call(app, "search_threads", alias="work", query="x")
    assert "note" not in r and r["next_page_token"] == "p3"


async def test_include_attachments_caps_thread_count(config, storage, who):
    seen = []

    def per_alias(alias):
        def lst(**kw):
            seen.append(kw["maxResults"])
            return {}
        return StrictGmail({"users.threads.list": lst, "users.threads.get": lambda **kw: {}})

    app = search_app(config, storage, per_alias)
    await call(app, "search_threads", alias="work", query="x", max_results=50, include_attachments=True)
    await call(app, "search_threads", alias="work", query="x", max_results=50)
    await call(app, "search_all_accounts", query="x", max_results_per_account=25, include_attachments=True)
    assert seen == [20, 50, 20, 20]


async def test_unlink_during_empty_search_still_answers(config, storage, who):
    def per_alias(alias):
        def lst(**kw):
            storage.delete_account(ALICE, "work")
            return {}
        return StrictGmail({"users.threads.list": lst, "users.threads.get": lambda **kw: {}})

    app = search_app(config, storage, per_alias)
    r = await call(app, "search_threads", alias="work", query="x")
    assert r["note"].startswith("No threads matched in 'work' (alice@work.com)")

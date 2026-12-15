"""create_attachment_download: original bytes over a short-lived, single-use POST."""

import concurrent.futures as cf
import hashlib
import threading
import time

import httplib2
import pytest
from google.auth.exceptions import RefreshError
from googleapiclient.errors import HttpError
from fastmcp.exceptions import ToolError
from starlette.testclient import TestClient

from surfski import gmail as g
from surfski import sending as snd
from surfski.config import ConfigError, load_config
from surfski.server import create_app
from surfski.storage import AccountNotFound

from .conftest import make_env
from .fakes import StrictGmail
from .test_attachments import FILES, Mailbox
from .test_server import ALICE, BOB, call, who  # noqa: F401  (fixture re-export)

PATH = "/attachments/download"
PDF = FILES["report.pdf"][1]


@pytest.fixture
def box():
    return Mailbox(FILES)


@pytest.fixture
def app(tmp_path, storage, box):
    storage.upsert_account(ALICE, "work", "alice@work.com", "rt", "s")
    storage.upsert_account(BOB, "secret", "bob@work.com", "rt", "s")
    cfg = load_config(make_env(tmp_path, ATTACHMENT_DOWNLOADS="true"))
    return create_app(cfg, storage=storage, with_auth=False, service_factory=lambda o, a: box.service())


@pytest.fixture
def web(app):
    return TestClient(app.http_app())


async def mint(app, ref="report.pdf", alias="work"):
    return await call(app, "create_attachment_download", alias=alias, message_id="m1", attachment=ref)


def fetch(web, token):
    return web.post(PATH, headers={"Authorization": f"Bearer {token}"})


@pytest.mark.parametrize("name", ["report.pdf", "photo.png"])
async def test_original_bytes(app, web, who, name):
    r = await mint(app, name)
    data = FILES[name][1]
    assert r["size"] == len(data) and r["sha256"] == hashlib.sha256(data).hexdigest()
    assert r["url"].endswith(PATH) and r["token"] not in r["url"]
    resp = fetch(web, r["token"])
    assert resp.status_code == 200 and resp.content == data
    assert resp.headers["content-type"] == "application/octet-stream"
    assert resp.headers["content-disposition"].startswith("attachment;")
    assert resp.headers["cache-control"] == "no-store"
    assert resp.headers["x-content-type-options"] == "nosniff"


async def test_single_use_and_not_spent_by_previews(app, web, who):
    token = (await mint(app))["token"]
    h = {"Authorization": f"Bearer {token}"}
    assert web.get(PATH, headers=h).status_code == 405
    assert web.head(PATH, headers=h).status_code == 405
    assert fetch(web, token).content == PDF
    again = fetch(web, token)
    assert again.status_code == 403 and PDF not in again.content


async def test_expired(app, web, who, monkeypatch):
    token = (await mint(app))["token"]
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + snd.DOWNLOAD_TTL_SECONDS + 5)
    assert fetch(web, token).status_code == 403


async def test_bad_missing_and_wrong_purpose_tokens(app, web, who, storage):
    assert web.post(PATH).status_code == 401
    token = (await mint(app))["token"]
    assert fetch(web, token[:-2] + ("AA" if token[-2:] != "AA" else "BB")).status_code == 403
    other = snd.issue_action(storage, b"s" * 43, owner=ALICE, alias="work", email="alice@work.com",
                             purpose=snd.PURPOSE_SEND, data={})
    assert fetch(web, other).status_code == 403


async def test_owner_isolation(app, who):
    with pytest.raises(ToolError, match="no linked account 'secret'"):
        await mint(app, alias="secret")


async def test_unlink_relink_and_changed_file_refused(app, web, who, storage, box):
    token = (await mint(app))["token"]
    storage.upsert_account(ALICE, "work", "other@work.com", "rt", "s")
    assert fetch(web, token).status_code == 403
    token = (await mint(app))["token"]
    storage.delete_account(ALICE, "work")
    assert fetch(web, token).status_code == 403
    storage.upsert_account(ALICE, "work", "alice@work.com", "rt", "s")
    token = (await mint(app))["token"]
    box.set_files({**FILES, "report.pdf": ("application/pdf", b"changed", None)})
    assert fetch(web, token).status_code == 410
    assert fetch(web, token).status_code == 403


async def test_gmail_failure_does_not_spend_the_token(app, web, who, box, monkeypatch):
    token = (await mint(app))["token"]
    with monkeypatch.context() as m:
        m.setattr(box, "attachment", lambda **kw: (_ for _ in ()).throw(RuntimeError("down")))
        assert fetch(web, token).status_code == 502
    assert fetch(web, token).content == PDF


async def test_size_limit(app, who, box):
    box.msg["payload"]["parts"][5]["body"]["size"] = 16 * 1024 * 1024
    with pytest.raises(ToolError, match="over this server's"):
        await mint(app)


async def test_hostile_filename_stays_out_of_command_and_headers(app, web, who, box):
    name = "a';rm -rf ~;'\r\nX-Evil: 1.pdf"
    box.set_files({name: ("application/pdf", PDF, None)})
    r = await mint(app, "1")
    assert "rm -rf" not in r["curl"]
    resp = fetch(web, r["token"])
    assert resp.content == PDF and "x-evil" not in resp.headers


async def test_audit_and_logs_hold_no_token(app, web, who, storage, caplog):
    caplog.set_level("DEBUG")
    r = await mint(app)
    fetch(web, r["token"])
    rows = storage.audit_rows(ALICE)[-2:]
    assert [x["tool"] for x in rows] == ["create_attachment_download", "attachment_download"]
    assert all(r["token"] not in x["detail"] and "report" not in x["detail"] for x in rows)
    assert r["token"] not in caplog.text


async def test_off_by_default(config, storage, who):
    app = create_app(config, storage=storage, with_auth=False)
    assert "create_attachment_download" not in {t.name for t in await app.list_tools()}
    assert TestClient(app.http_app()).post(PATH).status_code == 404


def test_config_rejects_junk(tmp_path):
    with pytest.raises(ConfigError, match="ATTACHMENT_DOWNLOADS"):
        load_config(make_env(tmp_path, ATTACHMENT_DOWNLOADS="maybe"))


async def test_relink_to_the_same_address_kills_the_token(app, web, who, storage):
    token = (await mint(app))["token"]
    storage.upsert_account(ALICE, "work", "alice@work.com", "rt", "s")
    assert fetch(web, token).status_code == 403


async def test_relink_during_download_withholds_the_file(app, web, who, storage, box, monkeypatch):
    token = (await mint(app))["token"]
    orig = box.attachment

    def relinks(**kw):
        storage.upsert_account(ALICE, "work", "alice@work.com", "rt", "s")
        return orig(**kw)

    monkeypatch.setattr(box, "attachment", relinks)
    resp = fetch(web, token)
    assert resp.status_code == 403 and PDF not in resp.content


@pytest.mark.parametrize("how", ["purge", "unlink", "relink"])
async def test_losing_the_link_while_minting_leaves_no_token(app, who, storage, box, monkeypatch, how):
    orig = box.attachment

    def during(**kw):
        if how == "purge":
            storage.purge_owner(ALICE)
        elif how == "unlink":
            storage.delete_account(ALICE, "work")
        else:
            storage.upsert_account(ALICE, "work", "alice@work.com", "rt", "s")
        return orig(**kw)

    monkeypatch.setattr(box, "attachment", during)
    with pytest.raises(ToolError, match="unlinked or relinked"):
        await mint(app)
    assert storage._conn.execute("SELECT COUNT(*) FROM action_tokens").fetchone()[0] == 0


async def test_unlink_during_failed_fetch_does_not_revive_the_token(app, web, who, storage, box, monkeypatch):
    token = (await mint(app))["token"]

    def unlinks(**kw):
        storage.delete_account(ALICE, "work")
        raise OSError("down")

    with monkeypatch.context() as m:
        m.setattr(box, "attachment", unlinks)
        assert fetch(web, token).status_code == 410
    storage.upsert_account(ALICE, "work", "alice@work.com", "rt", "s")
    assert fetch(web, token).status_code == 403


async def test_parallel_requests_cause_one_fetch(app, web, who, box, monkeypatch):
    token = (await mint(app))["token"]
    orig, lock, fetches = box.attachment, threading.Lock(), []

    def slow(**kw):
        with lock:
            fetches.append(1)
        time.sleep(0.3)
        return orig(**kw)

    monkeypatch.setattr(box, "attachment", slow)
    with web, cf.ThreadPoolExecutor(20) as ex:
        codes = list(ex.map(lambda _: fetch(web, token).status_code, range(20)))
    assert codes.count(200) == 1 and codes.count(403) == 19 and len(fetches) == 1


async def test_failed_tries_are_capped(app, web, who, box, monkeypatch):
    token = (await mint(app))["token"]
    calls = []

    def down(**kw):
        calls.append(1)
        raise OSError("down")

    monkeypatch.setattr(box, "attachment", down)
    codes = [fetch(web, token).status_code for _ in range(6)]
    assert codes == [502, 502, 410, 403, 403, 403] and len(calls) == snd.DOWNLOAD_MAX_TRIES


@pytest.mark.parametrize("name", ["report.pdf", "", " padded.pdf "])
async def test_root_attachment_with_rotating_ids(app, web, who, box, monkeypatch, name):
    n = []

    def get(**kw):
        n.append(1)
        return {"id": "m1", "payload": {"partId": "", "mimeType": "application/pdf", "filename": name,
                                        "headers": [], "body": {"size": len(PDF), "attachmentId": f"rot{len(n)}-5"}}}

    monkeypatch.setattr(box, "service", lambda: StrictGmail(
        {"users.messages.get": get, "users.messages.attachments.get": box.attachment}))
    r = await mint(app, "rot1-5")
    assert fetch(web, r["token"]).content == PDF


async def test_non_ascii_token_is_refused(app, web, who):
    assert web.post(PATH, headers={"Authorization": b"Bearer abc.\xe9"}).status_code == 403


async def test_long_filename_header_is_bounded(app, web, who, box):
    box.set_files({"\u534e" * 5000 + ".pdf": ("application/pdf", PDF, None)})
    resp = fetch(web, (await mint(app, "1"))["token"])
    assert resp.content == PDF and len(resp.headers["content-disposition"]) < 2000


async def test_works_with_auth_enabled(app, who, storage, box, caplog):
    caplog.set_level("DEBUG")
    token = (await mint(app))["token"]
    secured = create_app(app.surfski["config"], storage=storage, with_auth=True,
                         service_factory=lambda o, a: box.service())
    with TestClient(secured.http_app()) as web:
        assert fetch(web, token).content == PDF
    assert token not in caplog.text


def test_storage_rejects_a_stale_link(storage):
    storage.upsert_account(ALICE, "work", "alice@work.com", "rt", "s")
    old = storage.link_id(ALICE, "work")
    storage.upsert_account(ALICE, "work", "alice@work.com", "rt", "s")
    assert storage.link_id(ALICE, "work") != old
    with pytest.raises(AccountNotFound):
        storage.add_action_token("n", ALICE, "work", "p", int(time.time()) + 60, "{}", link=old)


def http_error(status, reason=""):
    body = f'{{"error": {{"errors": [{{"reason": "{reason}"}}]}}}}'.encode()
    return HttpError(httplib2.Response({"status": status}), body)


@pytest.mark.parametrize("err,transient", [
    (http_error(403, "userRateLimitExceeded"), True), (http_error(403, "rateLimitExceeded"), True),
    (http_error(403, "insufficientPermissions"), False), (http_error(408), True), (http_error(429), True),
    (http_error(503), True), (http_error(404), False), (http_error(401), False),
    (RefreshError("down", retryable=True), True), (RefreshError("invalid_grant"), False),
    (g.GmailError("x"), False), (AccountNotFound("x"), False), (TimeoutError(), True),
])
async def test_only_transient_errors_keep_the_token(app, web, who, box, monkeypatch, err, transient):
    token = (await mint(app))["token"]

    def fail(**kw):
        raise err

    with monkeypatch.context() as m:
        m.setattr(box, "attachment", fail)
        assert fetch(web, token).status_code == (502 if transient else 410)
    assert fetch(web, token).status_code == (200 if transient else 403)


async def test_rename_and_back_during_failed_fetch_keeps_it_dead(app, web, who, storage, box, monkeypatch):
    token = (await mint(app))["token"]

    def renames(**kw):
        storage.rename_account(ALICE, "work", "x")
        storage.rename_account(ALICE, "x", "work")
        raise OSError("down")

    with monkeypatch.context() as m:
        m.setattr(box, "attachment", renames)
        assert fetch(web, token).status_code == 410
    assert fetch(web, token).status_code == 403


async def test_junk_tokens_do_not_wait_for_a_slot(app, web, who, box, monkeypatch):
    tokens = [(await mint(app))["token"] for _ in range(2)]
    orig, started, release = box.attachment, threading.Semaphore(0), threading.Event()

    def blocked(**kw):
        started.release()
        assert release.wait(10)
        return orig(**kw)

    monkeypatch.setattr(box, "attachment", blocked)
    with web, cf.ThreadPoolExecutor(3) as ex:
        real = [ex.submit(fetch, web, t) for t in tokens]
        try:
            assert all(started.acquire(timeout=5) for _ in tokens)
            assert ex.submit(fetch, web, "junk.junk").result(timeout=5).status_code == 403
        finally:
            release.set()
        assert [f.result().status_code for f in real] == [200, 200]

"""create_attachment_download: original bytes over a short-lived, single-use POST."""

import hashlib
import time

import pytest
from fastmcp.exceptions import ToolError
from starlette.testclient import TestClient

from surfski import sending as snd
from surfski.config import ConfigError, load_config
from surfski.server import create_app

from .conftest import make_env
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
    assert fetch(web, token).status_code == 502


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

import io

import pytest

import app as app_module


@pytest.fixture
def client():
    app_module.app.config["TESTING"] = True
    return app_module.app.test_client()


def test_index_serves_frontend(client):
    r = client.get("/")
    assert r.status_code == 200
    assert b"/static/app.js" in r.data


def test_analyse_upload(client):
    data = {"chat": (io.BytesIO("06/12/2026, 08:15 - Mak: hi\n".encode()), "chat.txt")}
    r = client.post("/analyse", data=data, content_type="multipart/form-data")
    assert r.status_code == 200
    assert r.json["total_messages"] == 1


def test_analyse_missing_file(client):
    r = client.post("/analyse", data={}, content_type="multipart/form-data")
    assert r.status_code == 400 and "error" in r.json


def test_analyse_too_large(client):
    data = {"chat": (io.BytesIO(b"x" * (2 * 1024 * 1024 + 10)), "chat.txt")}
    r = client.post("/analyse", data=data, content_type="multipart/form-data")
    assert r.status_code == 413


def test_sample_missing_returns_json_error(client, monkeypatch, tmp_path):
    monkeypatch.setattr(app_module, "SAMPLE_FILE", tmp_path / "nope.txt")
    r = client.get("/analyse/sample")
    assert r.status_code == 404 and "error" in r.json


def test_sample_present(client, monkeypatch, tmp_path):
    f = tmp_path / "family_chat_android.txt"
    f.write_text("06/12/2026, 08:15 - Mak: hi\n", encoding="utf-8")
    monkeypatch.setattr(app_module, "SAMPLE_FILE", f)
    r = client.get("/analyse/sample")
    assert r.status_code == 200 and r.json["total_messages"] == 1

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import agent  # noqa: E402
import app as app_module  # noqa: E402


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    monkeypatch.setenv("SANDBOX_DIR", str(sandbox))
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    monkeypatch.delenv("AGENT_AUTH_TOKEN", raising=False)
    agent.reset_state()
    return TestClient(app_module.app)


def test_health_and_index(client: TestClient) -> None:
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}

    page = client.get("/")
    assert page.status_code == 200
    assert "Windows CRUD AI Agent" in page.text


def test_read_list_dir_and_system_info_autorun(client: TestClient) -> None:
    res = client.post("/chat", json={"message": "list files"})
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "completed"
    assert body["tool"] == "list_dir"

    sys_res = client.post("/chat", json={"message": "system info"})
    assert sys_res.status_code == 200
    sys_body = sys_res.json()
    assert sys_body["status"] == "completed"
    assert sys_body["tool"] == "get_system_info"
    assert sys_body["ok"] is True


def test_create_read_update_delete_with_approval(client: TestClient) -> None:
    # CREATE requires approval
    create_req = client.post(
        "/chat", json={"message": "create notes.txt with Hello Sandbox"}
    ).json()
    assert create_req["status"] == "approval_required"
    assert create_req["operation"] == "CREATE"

    # Approve CREATE
    exec_create = client.post(
        "/approve", json={"action_id": create_req["action_id"], "approved": True}
    ).json()
    assert exec_create["status"] == "executed"
    assert exec_create["ok"] is True

    # READ auto-runs
    read_res = client.post("/chat", json={"message": "read notes.txt"}).json()
    assert read_res["status"] == "completed"
    assert read_res["reply"] == "Hello Sandbox"

    # UPDATE requires approval
    upd_req = client.post(
        "/chat", json={"message": "update notes.txt with Updated Content"}
    ).json()
    assert upd_req["status"] == "approval_required"
    assert upd_req["operation"] == "UPDATE"
    exec_upd = client.post(
        "/approve", json={"action_id": upd_req["action_id"], "approved": True}
    ).json()
    assert exec_upd["status"] == "executed"

    assert client.post("/chat", json={"message": "read notes.txt"}).json()["reply"] == "Updated Content"

    # DELETE denied leaves file intact
    del_req1 = client.post("/chat", json={"message": "delete notes.txt"}).json()
    assert del_req1["status"] == "approval_required"
    assert del_req1["operation"] == "DELETE"
    denied = client.post(
        "/approve", json={"action_id": del_req1["action_id"], "approved": False}
    ).json()
    assert denied["status"] == "denied"
    assert client.post("/chat", json={"message": "read notes.txt"}).json()["ok"] is True

    # DELETE approved removes file
    del_req2 = client.post("/chat", json={"message": "delete notes.txt"}).json()
    exec_del = client.post(
        "/approve", json={"action_id": del_req2["action_id"], "approved": True}
    ).json()
    assert exec_del["status"] == "executed"

    # Logs captured all operations
    logs = client.get("/logs").json()["logs"]
    assert any(entry["status"] == "denied" for entry in logs)
    assert any(entry["operation"] == "CREATE" for entry in logs)


def test_blocks_destructive_powershell_and_path_traversal(client: TestClient) -> None:
    bad_ps = client.post(
        "/chat", json={"message": "run powershell Format-Volume -DriveLetter C"}
    ).json()
    assert bad_ps["status"] == "blocked"
    assert "blocked" in bad_ps["reply"].lower()

    bad_iex = client.post(
        "/chat", json={"message": "run powershell iex (Get-Content x.ps1)"}
    ).json()
    assert bad_iex["status"] == "blocked"

    traversal = client.post(
        "/chat", json={"message": "create ../../escape.txt with nope"}
    ).json()
    assert traversal["status"] == "blocked"
    assert "escapes" in traversal["reply"].lower()


def test_bearer_auth_token_enforcement(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENT_AUTH_TOKEN", "secret-token")
    assert client.get("/health").status_code == 200
    assert client.post("/chat", json={"message": "list files"}).status_code == 401
    assert client.get("/logs").status_code == 401

    ok = client.post(
        "/chat",
        json={"message": "list files"},
        headers={"Authorization": "Bearer secret-token"},
    )
    assert ok.status_code == 200

from pathlib import Path

import yaml
from fastapi.testclient import TestClient

from jinni.web.production import create_app


def test_compose_security():
    doc = yaml.safe_load(Path("docker-compose.prod.yml").read_text())
    assert set(doc["services"]) == {"jinni-ui", "egress-gateway"}
    assert doc["networks"]["jinni-internal"]["internal"] is True
    for service in doc["services"].values():
        assert service["read_only"] is True and service["user"] == "10001:10001"
        assert service["networks"] == ["jinni-internal"]
        assert service["cap_drop"] == ["ALL"]
        assert all(p.startswith("127.0.0.1:") for p in service["ports"])
        assert "./data:/data" in service["volumes"]
    assert "./vault:/vault:ro" in doc["services"]["egress-gateway"]["volumes"]
    assert all("vault" not in m for m in doc["services"]["jinni-ui"]["volumes"])


def test_container_ui_factory(tmp_path, monkeypatch):
    monkeypatch.setenv("JINNI_DATA_DIR", str(tmp_path))
    with TestClient(create_app(), base_url="http://127.0.0.1") as client:
        assert client.get("/api/overview").json()["tasks"] == []
        assert client.get("/api/overview", headers={"Host": "evil.example"}).status_code == 403

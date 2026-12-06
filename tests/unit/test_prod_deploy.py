import subprocess
import sys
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
        assert "jinni-internal" in service["networks"]
        assert service["cap_drop"] == ["ALL"]
        assert "./data:/data" in service["volumes"]
    gw = doc["services"]["egress-gateway"]
    assert gw["networks"] == ["jinni-internal"]
    assert "ports" not in gw
    assert "./vault:/vault:ro" in gw["volumes"]
    ui = doc["services"]["jinni-ui"]
    assert all(p.startswith("127.0.0.1:") for p in ui["ports"])
    assert all("vault" not in m for m in ui["volumes"])


def test_container_ui_factory(tmp_path, monkeypatch):
    monkeypatch.setenv("JINNI_DATA_DIR", str(tmp_path))
    with TestClient(create_app(), base_url="http://127.0.0.1") as client:
        assert client.get("/api/overview").json()["tasks"] == []
        assert client.get("/api/overview", headers={"Host": "evil.example"}).status_code == 403


def test_cold_import_production_module():
    subprocess.run(
        [sys.executable, "-c", "import jinni.web.production"],
        check=True,
    )

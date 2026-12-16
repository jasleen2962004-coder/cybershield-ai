import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERSHIELD_DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.setenv("CYBERSHIELD_REPORT_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("INTEL_AUTO_REFRESH", "false")
    for k in ("VIRUSTOTAL_API_KEY", "GOOGLE_SAFE_BROWSING_API_KEY", "GEMINI_API_KEY", "URLHAUS_AUTH_KEY"):
        monkeypatch.delenv(k, raising=False)
    import importlib
    from database import db
    importlib.reload(db)
    from services import reports, ratelimit
    reports.REPORT_DIR = str(tmp_path / "reports")
    ratelimit.reset()
    import main
    importlib.reload(main)
    from fastapi.testclient import TestClient
    with TestClient(main.app) as c:
        yield c


class FakeResp:
    def __init__(self, status=200, js=None, text="", headers=None):
        self.status_code, self._js, self.text, self.headers = status, js, text, headers or {"content-type": "application/json"}

    def json(self):
        return self._js

    def close(self):
        pass


@pytest.fixture()
def no_dns(monkeypatch):
    """Offline-safe DNS: everything resolves to a public address except names containing 'internal'."""
    def fake(host):
        return ["10.0.0.5"] if "internal" in host else ["93.184.216.34"]
    import services.safe_http as sh, services.url_intel as ui
    monkeypatch.setattr(sh, "resolve", fake)
    monkeypatch.setattr(ui, "resolve", fake)
    return fake

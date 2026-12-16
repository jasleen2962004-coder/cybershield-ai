"""Tests for the six v3 modules. Network and Gemini are always mocked."""
import io
import json
import shutil
import sqlite3
from pathlib import Path

import pytest

from tests.conftest import FakeResp


# ---------------------------------------------------------------- migration
def test_migration_keeps_existing_records(tmp_path, monkeypatch):
    src = Path(__file__).resolve().parent.parent / "database" / "cybershield.db"
    if not src.exists():
        pytest.skip("no bundled db")
    copy = tmp_path / "copy.db"
    shutil.copy(src, copy)

    def counts():
        c = sqlite3.connect(copy)
        names = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        out = {n: c.execute(f"SELECT COUNT(*) FROM {n}").fetchone()[0] for n in names}
        c.close()
        return out

    before = counts()
    monkeypatch.setenv("CYBERSHIELD_DB_PATH", str(copy))
    import importlib
    from database import db, modules_db
    importlib.reload(db)
    db.init_db()
    modules_db.init_modules_db()
    modules_db.init_modules_db()  # idempotent
    after = counts()
    for t, n in before.items():
        assert after[t] == n, t
    for t in ("incident_reports", "incident_steps", "network_audits", "site_audits", "login_events", "login_audits", "chat_sessions", "chat_messages"):
        assert t in after


# ---------------------------------------------------------------- incident
def _make_incident(client, **answers):
    r = client.post("/api/incident", json={"incident_type": "otp_shared", "answers": {"when": "last_hour", "money_moved": "yes", "entered": ["otp"], "otp_for": "bank", **answers}})
    assert r.status_code == 200, r.text
    return r.json()


def test_incident_flow_without_ai(client):
    types = client.get("/api/incident/types").json()
    assert len(types["types"]) == 7 and "OTP" in types["warning"]
    inc = _make_incident(client)
    assert inc["ai_status"] == "not_configured" and "unavailable" in inc["ai_note"]
    assert inc["risk_level"] in ("high", "critical") and inc["steps"][0]["step_key"] == "contact_bank"
    assert any(r["key"] == "in_1930" for r in inc["resources"])
    k = inc["steps"][0]["step_key"]
    r = client.patch(f"/api/incident/{inc['id']}/steps/{k}", json={"completed": True}).json()
    assert r["progress"]["done"] == 1 and r["steps"][0]["completed_at"]
    s = client.post(f"/api/incident/{inc['id']}/summary", json={"close": True}).json()
    assert s["status"] == "closed" and "Incident summary" in s["final_summary"]
    assert client.get("/api/incident").json()["items"][0]["progress"]["done"] == 1
    assert client.get(f"/api/incident/{inc['id']}").status_code == 200
    assert client.get("/api/incident/999").status_code == 404


def test_incident_rejects_secrets_in_text(client):
    for bad in ("my otp is 123456", "card 4111 1111 1111 1111", "password: hunter22"):
        r = client.post("/api/incident", json={"incident_type": "otp_shared", "answers": {"details": bad}})
        assert r.status_code == 422, bad
    assert client.post("/api/incident", json={"incident_type": "nope", "answers": {}}).status_code == 422


def test_incident_gemini_only_reorders_known_steps(client, monkeypatch):
    from services import gemini_rest
    monkeypatch.setenv("GEMINI_API_KEY", "k" * 20)
    reply = {"priority_order": ["keep_evidence", "evil_new_step", "contact_bank"], "notes": {"keep_evidence": "Do this first.", "bogus": "x"}, "summary": "Sum.", "watchouts": ["Watch SIM swap"]}
    monkeypatch.setattr(gemini_rest, "generate", lambda *a, **k: {"status": "ok", "text": json.dumps(reply), "message": ""})
    inc = _make_incident(client)
    keys = [s["step_key"] for s in inc["steps"]]
    assert keys[:2] == ["keep_evidence", "contact_bank"] and "evil_new_step" not in keys
    assert inc["steps"][0]["ai_note"] == "Do this first." and inc["ai_status"] == "ok"
    assert any(r["source"] == "ai" for r in inc["risks"])


def test_incident_ai_failure_falls_back(client, monkeypatch):
    from services import gemini_rest
    monkeypatch.setenv("GEMINI_API_KEY", "k" * 20)
    monkeypatch.setattr(gemini_rest, "generate", lambda *a, **k: {"status": "rate_limited", "text": "", "message": "limit"})
    inc = _make_incident(client)
    assert inc["ai_status"] == "rate_limited" and inc["steps"]


# ---------------------------------------------------------------- network
def test_network_audit(client):
    body = {"encryption": "wep", "wps_enabled": "yes", "default_admin_changed": "no", "firmware_installed": "1.0.0", "firmware_latest_known": "2.0.1",
            "devices_text": "phone, AA:BB:CC:DD:EE:01, 192.168.0.4\nstranger 192.168.0.9 AA:BB:CC:DD:EE:99", "known_devices_text": "AA:BB:CC:DD:EE:01"}
    r = client.post("/api/network-audit", json=body).json()
    assert r["risk_level"] in ("high", "critical") and r["firmware_status"]["status"] == "outdated"
    assert r["device_info"]["potentially_unknown"] == 1
    assert client.get(f"/api/network-audit/{r['id']}").status_code == 200


def test_network_audit_unknowns_are_not_safe_and_no_invented_devices(client):
    r = client.post("/api/network-audit", json={}).json()
    assert r["checks_run"] == 0 and r["risk_score"] == 0
    assert r["device_info"]["message"] == "No device information provided" and r["device_info"]["devices"] == []
    assert len(r["not_checked"]) == r["checks_total"]


def test_network_config_parser_hides_secrets():
    from services import network_audit as n
    p = n.parse_config("ssid=Home\nsecurity_mode=WPA2-PSK\nwpa_psk=supersecret1\nwps=disabled\nmystery=1")
    assert p["values"]["encryption"] == "wpa2" and p["values"]["wps_enabled"] == "no"
    assert "wpa_psk" in p["ignored_sensitive"] and "supersecret1" not in json.dumps(p)
    assert "mystery" in p["unrecognized"]
    assert n.parse_config('{"wifi": {"security": "WPA3", "upnp": true}}')["values"]["encryption"] == "wpa3"


# ---------------------------------------------------------------- site audit
def test_site_audit_requires_authorization_and_valid_domain(client):
    assert client.post("/api/site-audit", json={"domain": "example.com", "authorized": False}).status_code == 400
    assert client.post("/api/site-audit", json={"domain": "http://127.0.0.1:8000", "authorized": True}).status_code == 422
    assert client.post("/api/site-audit", json={"domain": "localhost", "authorized": True}).status_code == 422


def test_site_audit_blocks_private_hosts(client, no_dns):
    r = client.post("/api/site-audit", json={"domain": "intranet.internal.example.com", "authorized": True})
    assert r.status_code == 422 and "private" in r.json()["detail"].lower()


def test_site_audit_end_to_end_mocked(client, no_dns, monkeypatch):
    from services import site_audit as sa
    monkeypatch.setattr(sa, "tls_probe", lambda h, ip: {"status": "ok", "protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "valid": True, "issuer": "Test CA", "subject": h,
                                                         "not_before": "x", "not_after": "y", "days_left": 60, "san": [h], "error": None, "cert_details_available": True})
    monkeypatch.setattr(sa, "http_redirect_probe", lambda h: {"status": "redirects", "code": 301, "permanent": True})
    monkeypatch.setattr(sa, "https_get", lambda h: {"status": "ok", "headers": {"strict-transport-security": "max-age=100"}, "cookies": ["sid=SECRETVALUE; Path=/"], "hops": [{"url": "https://x/", "status_code": 200}]})

    def fake_dns(name, t):
        if t == "MX":
            return ["10 mail.example.com."]
        return []
    monkeypatch.setattr(sa, "_dns_query", fake_dns)
    r = client.post("/api/site-audit", json={"domain": "Example.com", "authorized": True})
    assert r.status_code == 200, r.text
    d = r.json()
    ids = {f["id"]: f for f in d["findings"]}
    assert ids["csp"]["status"] == "fail" and ids["hsts"]["status"] == "warn" and ids["spf"]["status"] == "fail" and ids["dmarc"]["status"] == "fail"
    assert "SECRETVALUE" not in json.dumps(d) and d["cookies"][0]["issues"]
    assert any(f["fix_key"] == "csp" and "nginx" in f["snippets"] for f in d["fixes"])
    assert d["risk_level"] in ("medium", "high")
    # per-domain limit: 3 per 10 minutes
    for _ in range(2):
        client.post("/api/site-audit", json={"domain": "example.com", "authorized": True})
    assert client.post("/api/site-audit", json={"domain": "example.com", "authorized": True}).status_code == 429


def test_site_audit_dns_failure_is_not_pass(monkeypatch):
    from services import site_audit as sa

    def boom(n, t):
        raise RuntimeError("Timeout")
    monkeypatch.setattr(sa, "_dns_query", boom)
    _, rows, f = sa.dns_checks("example.com")
    assert all(r["status"] == "not_checked" for r in rows) and all(x["status"] == "not_checked" for x in f)


def test_header_analysis_unsafe_csp():
    from services import site_audit as sa
    _, f = sa.analyze_headers({"content-security-policy": "script-src 'self' 'unsafe-inline' 'unsafe-eval' *"}, True)
    csp = next(x for x in f if x["id"] == "csp")
    assert csp["status"] == "warn" and "unsafe-inline" in csp["detail"] and "unsafe-eval" in csp["detail"]


# ---------------------------------------------------------------- login monitor
def _csv():
    lines = ["time,result,ip,country,browser,user"]
    for d in range(1, 15):
        for h in (9, 10, 14, 16):
            lines.append(f"2026-01-{d:02d}T{h:02d}:15:00Z,success,1.2.3.4,IN,Chrome,a@x.com")
    for m in range(6):
        lines.append(f"2026-01-14T03:0{m}:00Z,failed,9.9.9.9,RU,curl,a@x.com")
    lines.append("2026-01-14T03:08:00Z,success,9.9.9.9,RU,curl,a@x.com")
    return "\n".join(lines).encode()


def test_login_monitor_file_flow_and_dedupe(client):
    data = _csv()
    pv = client.post("/api/login-monitor/preview", files={"file": ("l.csv", data, "text/csv")}).json()
    assert pv["suggested_mapping"]["timestamp"] == "time" and pv["row_count"] == 63
    form = {"mapping": json.dumps(pv["suggested_mapping"]), "scope": "upload"}
    r1 = client.post("/api/login-monitor/analyze-file", files={"file": ("l.csv", data, "text/csv")}, data=form).json()
    types = {a["type"] for a in r1["alerts"]}
    assert {"brute_force", "success_after_failures", "new_location"} <= types
    assert r1["anomaly_model"]["status"] == "ok" and r1["ingest"]["newly_stored"] == 63
    r2 = client.post("/api/login-monitor/analyze-file", files={"file": ("l.csv", data, "text/csv")}, data=form).json()
    assert r2["ingest"]["newly_stored"] == 0 and r2["ingest"]["already_stored"] == 63
    assert client.get("/api/login-monitor/audits").json()["items"]
    assert client.get(f"/api/login-monitor/audits/{r1['id']}").status_code == 200


def test_login_monitor_small_log_uses_rules_only_and_notes_missing_location(client):
    ev = [{"timestamp": f"2026-02-01T10:0{i}:00Z", "status": "failure", "account": "u"} for i in range(6)]
    r = client.post("/api/login-monitor/analyze-manual", json={"events": ev}).json()
    assert r["anomaly_model"]["status"] == "not_enough_history" and "Not enough history" in r["anomaly_model"]["message"]
    assert any("Location analysis wasn't possible" in n for n in r["notes"])
    assert any(a["type"] == "brute_force" for a in r["alerts"])


def test_login_monitor_limits(client):
    big = b"time,result\n" + b"2026-01-01T00:00:00Z,ok\n" * 5001
    r = client.post("/api/login-monitor/preview", files={"file": ("b.csv", big, "text/csv")})
    assert r.status_code == 422
    huge = b"a" * (2 * 1024 * 1024 + 10)
    assert client.post("/api/login-monitor/preview", files={"file": ("h.csv", huge, "text/csv")}).status_code == 413
    bad = client.post("/api/login-monitor/analyze-file", files={"file": ("l.csv", b"time,result\n2026-01-01T00:00:00Z,ok\n", "text/csv")}, data={"mapping": json.dumps({"timestamp": "nope", "status": "result"})})
    assert bad.status_code == 422


# ---------------------------------------------------------------- chatbot
def test_chatbot_not_configured_has_no_fake_answers(client):
    assert client.get("/api/chatbot/status").json()["configured"] is False
    sid = client.post("/api/chatbot/sessions").json()["id"]
    r = client.post(f"/api/chatbot/sessions/{sid}/messages", json={"content": "What is phishing?"}).json()
    assert r["status"] == "not_configured" and isinstance(r["message"], str)
    assert client.get(f"/api/chatbot/sessions/{sid}").json()["messages"] == []


def test_chatbot_session_lifecycle_and_report_context(client, monkeypatch):
    from services import gemini_rest
    from database import db
    monkeypatch.setenv("GEMINI_API_KEY", "k" * 20)
    seen = {}

    def fake(system, contents, **kw):
        seen["contents"] = contents
        return {"status": "ok", "text": "## Tips\n- use **2FA**", "message": ""}
    monkeypatch.setattr(gemini_rest, "generate", fake)
    aid = db.save_analysis("message", "x", {"risk_score": 80, "risk_level": "high", "is_scam": True, "scam_type": "Phishing", "explanation": "Looks bad", "risk_indicators": [{"label": "Urgency"}]})
    sid = client.post("/api/chatbot/sessions").json()["id"]
    r = client.post(f"/api/chatbot/sessions/{sid}/messages", json={"content": "explain this password phishing report", "report_id": aid}).json()
    assert r["status"] == "ok" and "AI-generated" in r["disclaimer"] and r["resources"]
    sent = seen["contents"][-1]["parts"][0]["text"]
    assert "<<<REPORT" in sent and "Looks bad" in sent
    client.post(f"/api/chatbot/sessions/{sid}/messages", json={"content": "and then?"})
    assert len(seen["contents"]) == 3  # history (user+model) + new turn
    assert len(client.get(f"/api/chatbot/sessions/{sid}").json()["messages"]) == 4
    assert client.post(f"/api/chatbot/sessions/{sid}/clear").status_code == 200
    assert client.get(f"/api/chatbot/sessions/{sid}").json()["messages"] == []
    assert client.delete(f"/api/chatbot/sessions/{sid}").status_code == 200
    assert client.get(f"/api/chatbot/sessions/{sid}").status_code == 404
    assert client.post(f"/api/chatbot/sessions/{client.post('/api/chatbot/sessions').json()['id']}/messages", json={"content": "x", "report_id": 9999}).status_code == 404


def test_chatbot_rate_limit_state(client, monkeypatch):
    from services import gemini_rest
    monkeypatch.setenv("GEMINI_API_KEY", "k" * 20)
    monkeypatch.setattr(gemini_rest, "generate", lambda *a, **k: {"status": "rate_limited", "text": "", "message": "slow down"})
    sid = client.post("/api/chatbot/sessions").json()["id"]
    r = client.post(f"/api/chatbot/sessions/{sid}/messages", json={"content": "hi"}).json()
    assert r["status"] == "rate_limited"


# ---------------------------------------------------------------- extension
def _fake_report(score=10, threats=None, rep_ok=True):
    return {"risk_score": score, "risk_level": "low" if score <= 30 else "high" if score <= 85 else "critical", "limitations": ["lim"],
            "url_report": {"threats": threats or [], "score_reasons": [{"label": "New domain", "points": 30, "kind": "domain", "explanation": "young"}],
                           "reputation": [{"status": "ok" if rep_ok else "not_configured"}], "coverage": {"not_checked": [{"name": "VT", "reason": "no key"}]}}}


def test_extension_check_is_passive_and_cached(client, no_dns, monkeypatch):
    from services import extension_service as es
    from database import db
    calls = []
    monkeypatch.setattr(es, "analyze_url_full", lambda u, active=False: calls.append((u, active)) or _fake_report(95, threats=[{"source": "URLhaus", "detail": "listed"}]))
    r = client.post("/api/extension/check", json={"url": "https://bad.example.com/x?y=1#frag"}).json()
    assert r["verdict"] == "confirmed" and r["confirmed"][0]["source"] == "URLhaus" and r["checked_at"]
    assert calls == [("https://bad.example.com/x?y=1", False)]
    r2 = client.post("/api/extension/check", json={"url": "https://bad.example.com/x?y=1"}).json()
    assert r2["cached"] is True and len(calls) == 1
    assert db.get_history() == [] and client.get("/api/extension/ping").json()["status"] == "ok"


@pytest.mark.parametrize("url", ["ftp://example.com", "chrome://settings", "http://localhost:8000/a", "http://127.0.0.1/", "http://192.168.1.1/", "https://intranet.internal.example.com/", "https://u:p@example.com/"])
def test_extension_rejects_bad_urls(client, no_dns, url):
    assert client.post("/api/extension/check", json={"url": url}).status_code == 422


def test_extension_verdicts(monkeypatch):
    from services import extension_service as es
    assert es.classify(_fake_report(10))["verdict"] == "low"
    assert es.classify(_fake_report(10, rep_ok=False))["verdict"] == "unknown"
    assert es.classify(_fake_report(70))["verdict"] == "suspicious"
    assert es.classify(_fake_report(45))["verdict"] == "caution"


def test_extension_inbound_rate_limit(client, no_dns, monkeypatch):
    from services import extension_service as es
    monkeypatch.setenv("EXTENSION_RATE_PER_MIN", "3")
    monkeypatch.setattr(es, "analyze_url_full", lambda u, active=False: _fake_report(5))
    codes = [client.post("/api/extension/check", json={"url": f"https://ok{i}.example.com/"}).status_code for i in range(5)]
    assert codes.count(429) == 2


# ---------------------------------------------------------------- overview + hub
def test_overview_and_reports_hub_empty_and_filled(client):
    o = client.get("/api/overview").json()
    assert o["kpis"]["analyses_total"] == 0 and o["posture"]["average_risk_7d"] is None and o["incident_timeline"] is None
    assert o["feed"]["auto_refresh_running"] is False and o["tactics"] == []
    from database import db
    db.save_analysis("message", "m", {"risk_score": 80, "risk_level": "high", "is_scam": True, "scam_type": "Phishing", "detected_tactics": [{"label": "Urgency", "explanation": "e"}]})
    inc = _make_incident(client)
    client.patch(f"/api/incident/{inc['id']}/steps/{inc['steps'][0]['step_key']}", json={"completed": True})
    o = client.get("/api/overview").json()
    assert o["kpis"]["analyses_total"] == 1 and o["kpis"]["high_or_critical"] == 1 and o["kpis"]["open_incidents"] == 1
    assert o["tactics"] == [{"label": "Urgency", "count": 1}] and o["heatmap"]["values"] == [[0, 0, 1, 0]]
    assert o["incident_timeline"]["steps"][0]["completed_at"] and o["posture"]["average_risk_7d"] == 80.0
    sec = client.get("/api/reports-hub/security").json()
    assert sec["kpis"]["total"] == 1 and sec["items"][0]["pdf_url"].endswith("/pdf")
    assert client.get("/api/reports-hub/investigations").json()["kpis"]["total"] == 0
    assert client.get("/api/reports-hub/incidents").json()["kpis"]["open"] == 1


def test_existing_system_status_unchanged(client):
    assert set(client.get("/api/system/status").json()) == {"integrations", "model"}

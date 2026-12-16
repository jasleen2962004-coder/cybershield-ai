"""
Suspicious Login & Activity Monitor - analyses ONLY the login logs the user provides (not continuous monitoring).
Rule-based detections always run; an IsolationForest anomaly model runs only with enough events and its
output is labelled a statistical anomaly, never proof of compromise.
"""
import csv
import hashlib
import io
import ipaddress
import json
import logging
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

import numpy as np
import pandas as pd
import requests

import config
from services import ratelimit
from services.safe_http import redact
from services.scoring import clamp, level_from_score

log = logging.getLogger("cybershield.login")
MAX_BYTES, MAX_ROWS = 2 * 1024 * 1024, 5000
FIELDS = ("timestamp", "status", "ip", "country", "device", "browser", "account")
SUCCESS = {"success", "succeeded", "successful", "ok", "true", "1", "allowed", "pass", "passed", "logged in", "login success", "login_success", "signin success"}
FAILURE = {"fail", "failed", "failure", "denied", "invalid", "false", "0", "blocked", "rejected", "error", "wrong password", "login failed", "login_failed", "unauthorized"}
HINTS = {
    "timestamp": ("timestamp", "time", "datetime", "date", "created", "when", "event_time", "ts"),
    "status": ("status", "result", "outcome", "success", "event", "action", "state"),
    "ip": ("ip", "ip_address", "ipaddress", "remote_addr", "source_ip", "client_ip", "src"),
    "country": ("country", "location", "geo", "region", "country_code"),
    "device": ("device", "device_name", "device_id", "platform", "os", "hostname"),
    "browser": ("browser", "user_agent", "useragent", "ua", "agent", "client"),
    "account": ("account", "user", "username", "user_id", "email", "login", "principal"),
}
SEV_W = {"critical": 35, "high": 25, "medium": 12, "low": 4, "info": 0}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


class LogError(ValueError):
    pass


# ------------------------------------------------------------------ file reading
def read_table(filename: str, data: bytes):
    if len(data) > MAX_BYTES:
        raise LogError("File is larger than 2 MB.")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("latin-1")
    name = (filename or "").lower()
    rows = None
    if name.endswith(".json") or text.lstrip()[:1] in "[{":
        try:
            obj = json.loads(text)
        except ValueError:
            raise LogError("The file is not valid JSON.")
        if isinstance(obj, dict):
            for k in ("events", "records", "logs", "data", "items", "entries"):
                if isinstance(obj.get(k), list):
                    obj = obj[k]
                    break
        if not isinstance(obj, list) or not all(isinstance(r, dict) for r in obj[:50]):
            raise LogError("JSON must be a list of event objects (or an object with an 'events' list).")
        rows = [{str(k): ("" if v is None else str(v)) for k, v in r.items() if not isinstance(v, (dict, list))} for r in obj if isinstance(r, dict)]
    else:
        try:
            dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t|")
        except csv.Error:
            dialect = csv.excel
        rows = [dict(r) for r in csv.DictReader(io.StringIO(text), dialect=dialect)]
    if not rows:
        raise LogError("No rows found in the file.")
    if len(rows) > MAX_ROWS:
        raise LogError(f"The file has {len(rows)} rows; the limit is {MAX_ROWS}.")
    cols = []
    for r in rows[:200]:
        for k in r:
            if k is not None and k not in cols:
                cols.append(k)
    return cols, rows


def suggest_mapping(columns):
    low = {c: re.sub(r"[^a-z0-9_]", "_", c.lower()).strip("_") for c in columns}
    mapping = {}
    for field, hints in HINTS.items():
        for h in hints:  # exact match first, then substring
            m = next((c for c, l in low.items() if l == h and c not in mapping.values()), None)
            if m:
                mapping[field] = m
                break
        else:
            m = next((c for c, l in low.items() if any(h in l for h in hints) and c not in mapping.values()), None)
            if m:
                mapping[field] = m
    return mapping


# ------------------------------------------------------------------ normalisation
_TZ_RE = re.compile(r"(z|utc|gmt|[+-]\d{2}:?\d{2})\s*$", re.I)


def _parse_times(values):
    """-> list of (datetime|None, had_tz)."""
    out = [None] * len(values)
    pending = []
    for i, v in enumerate(values):
        s = str(v).strip()
        if re.fullmatch(r"\d{10}(\.\d+)?", s):
            out[i] = (datetime.fromtimestamp(float(s), tz=timezone.utc), True)
        elif re.fullmatch(r"\d{13}", s):
            out[i] = (datetime.fromtimestamp(int(s) / 1000, tz=timezone.utc), True)
        elif s:
            pending.append(i)
        else:
            out[i] = (None, False)
    if pending:
        parsed = pd.to_datetime(pd.Series([str(values[i]).strip() for i in pending]), utc=True, errors="coerce", format="mixed")
        for i, ts in zip(pending, parsed):
            out[i] = (None, False) if pd.isna(ts) else (ts.to_pydatetime(), bool(_TZ_RE.search(str(values[i]).strip())))
    return out


def _status(v):
    s = str(v or "").strip().lower()
    return "success" if s in SUCCESS else "failure" if s in FAILURE else None


def _clean(v, n=120):
    s = str(v or "").strip()
    return s[:n] or None


def normalise_rows(rows, mapping):
    """-> (events, stats). events are dicts with ISO ts; invalid rows are counted, not silently dropped."""
    for f in FIELDS:
        c = mapping.get(f)
        if c is not None and c != "" and c not in (rows[0].keys() if rows else []):
            raise LogError(f"Mapped column “{c}” for {f} does not exist in the file.")
    if not mapping.get("timestamp") or not mapping.get("status"):
        raise LogError("Map at least the timestamp and status columns.")
    times = _parse_times([r.get(mapping["timestamp"], "") for r in rows])
    events, seen, bad_ts, dup_in_file, unknown_status = [], set(), 0, 0, Counter()
    for r, (dt, had_tz) in zip(rows, times):
        raw_status = r.get(mapping["status"], "")
        st = _status(raw_status)
        if st is None:
            unknown_status[str(raw_status)[:30]] += 1
        if dt is None:
            bad_ts += 1
        g = lambda f, n=120: _clean(r.get(mapping[f]), n) if mapping.get(f) else None
        ev = {"account": (g("account", 80) or "").lower() or None, "ts": dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None,
              "tz": had_tz, "status": st, "ip": g("ip", 64), "country": (g("country", 60) or None), "device": g("device"), "browser": g("browser", 160)}
        h = hashlib.sha256("|".join(str(ev[k] or "").lower() for k in ("account", "ts", "status", "ip", "country", "device", "browser")).encode()).hexdigest()
        if h in seen:
            dup_in_file += 1
            continue
        seen.add(h)
        ev["hash"] = h
        events.append(ev)
    return events, {"rows_read": len(rows), "duplicates_in_file": dup_in_file, "bad_timestamps": bad_ts,
                    "unrecognised_status_values": [{"value": k, "count": c} for k, c in unknown_status.most_common(8)], "unrecognised_status_rows": sum(unknown_status.values())}


# ------------------------------------------------------------------ optional geolocation
def enrich_geo(events):
    if not config.get_bool("ENABLE_GEOLOCATION", True):
        return {"status": "disabled", "message": "Geolocation is switched off on this server (ENABLE_GEOLOCATION=false)."}
    ips = []
    for e in events:
        if not e.get("country") and e.get("ip"):
            try:
                a = ipaddress.ip_address(e["ip"])
            except ValueError:
                continue
            if not (a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast) and e["ip"] not in ips:
                ips.append(e["ip"])
    ips = ips[:100]
    if not ips:
        return {"status": "ok", "looked_up": 0, "message": "No public IPs without a country needed lookup."}
    if not ratelimit.allow("ipapi", 10):
        return {"status": "rate_limited", "message": "IP lookup rate limit reached - try later."}
    try:
        r = requests.post("http://ip-api.com/batch?fields=status,countryCode,query", json=ips, timeout=(5, 15))
        geo = {g["query"]: g.get("countryCode") for g in r.json() if g.get("status") == "success"} if r.status_code == 200 else {}
    except (requests.RequestException, ValueError) as exc:
        log.warning("geo lookup failed: %s", redact(exc))
        return {"status": "error", "message": "IP lookup failed; analysis continued without it."}
    for e in events:
        if not e.get("country") and e.get("ip") in geo:
            e["country"] = geo[e["ip"]]
    return {"status": "ok", "looked_up": len(geo), "message": f"Looked up {len(geo)} of {len(ips)} IP(s) with a third-party service (ip-api.com)."}


# ------------------------------------------------------------------ analysis
def _dt(e):
    return datetime.strptime(e["ts"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _alert(type_, sev, account, ts, title, reason, evidence=None):
    return {"type": type_, "severity": sev, "account": account, "ts": ts, "title": title, "reason": reason, "evidence": evidence or []}


def analyze(events, min_ml=None):
    min_ml = min_ml if min_ml is not None else config.get_int("LOGIN_MIN_EVENTS_FOR_ML", 30)
    dated = sorted([e for e in events if e.get("ts")], key=lambda e: e["ts"])
    undated = len(events) - len(dated)
    notes, alerts = [], []
    by_acct = defaultdict(list)
    for e in dated:
        by_acct[e.get("account") or "(no account column)"].append(e)
    has_country = any(e.get("country") for e in dated)
    has_device = any(e.get("device") or e.get("browser") for e in dated)
    if undated:
        notes.append(f"{undated} event(s) had no usable timestamp and were left out of the time-based checks.")
    if not has_country:
        notes.append("Location analysis wasn't possible: the log has no location/country data (you can opt in to IP lookup).")
    if not has_device:
        notes.append("Device/browser analysis wasn't possible: the log has no device or browser data.")
    if dated and not all(e.get("tz") for e in dated):
        notes.append("Some timestamps have no timezone; they were treated as UTC. Impossible-travel checks use only timestamps with an explicit timezone or epoch time.")

    new_dev_flag, new_ctry_flag, recent_fail = {}, {}, {}
    for acct, evs in by_acct.items():
        fails = [e for e in evs if e["status"] == "failure"]
        # --- brute force (>=5 failures in 10 minutes), one alert per burst
        i, last_alert_end = 0, None
        times = [_dt(e) for e in fails]
        for j in range(len(fails)):
            while times[j] - times[i] > timedelta(minutes=10):
                i += 1
            if j - i + 1 >= 5 and (last_alert_end is None or times[i] > last_alert_end):
                burst = fails[i:j + 1]
                ips = sorted({b["ip"] for b in burst if b.get("ip")})
                alerts.append(_alert("brute_force", "high" if len(burst) < 10 else "critical", acct, burst[0]["ts"], "Burst of failed logins",
                                     f"{len(burst)} failed logins within 10 minutes" + (f" from {len(ips)} IP address(es)" if ips else "") + ".", ips[:5]))
                last_alert_end = times[j]
        # --- success after many failures
        for e in evs:
            if e["status"] != "success":
                continue
            t = _dt(e)
            prior = [f for f, ft in zip(fails, times) if timedelta(0) <= t - ft <= timedelta(minutes=30)]
            if len(prior) >= 5:
                alerts.append(_alert("success_after_failures", "critical" if len(prior) >= 10 else "high", acct, e["ts"], "Successful login after many failures",
                                     f"A login succeeded after {len(prior)} failed attempts in the previous 30 minutes - consistent with a guessed password (or a user who forgot it)."))
        # --- recent failure counts (for ML) + new location / device
        seen_c, seen_d, n_c, n_d = set(), set(), 0, 0
        for k, e in enumerate(evs):
            t = _dt(e)
            recent_fail[e["hash"]] = sum(1 for f, ft in zip(fails, times) if timedelta(0) < t - ft <= timedelta(minutes=10))
            new_c = new_d = 0
            if e.get("country"):
                if seen_c and e["country"] not in seen_c and n_c >= 5:
                    new_c = 1
                    alerts.append(_alert("new_location", "medium" if e["status"] == "success" else "low", acct, e["ts"], "Login from a new country",
                                         f"{e['country']} was not seen before for this account (previously: {', '.join(sorted(seen_c))[:80]}). Location comes from the log or IP lookup and can be wrong (VPNs, travel).", [e["country"]]))
                seen_c.add(e["country"]); n_c += 1
            dev = " / ".join(x for x in (e.get("device"), e.get("browser")) if x)
            if dev:
                if seen_d and dev not in seen_d and n_d >= 5:
                    new_d = 1
                    alerts.append(_alert("new_device", "medium" if e["status"] == "success" else "low", acct, e["ts"], "Unfamiliar device or browser",
                                         f"“{dev[:90]}” was not seen before for this account.", [dev[:90]]))
                seen_d.add(dev); n_d += 1
            new_ctry_flag[e["hash"]], new_dev_flag[e["hash"]] = new_c, new_d
        # --- unusual hours vs the account's own baseline
        succ = [e for e in evs if e["status"] == "success"]
        if len(succ) >= 10:
            hours = [_dt(e).hour for e in succ]
            flagged = 0
            for e, h in zip(succ, hours):
                near = sum(1 for o in hours if min((o - h) % 24, (h - o) % 24) <= 1) - 1
                if near == 0 and flagged < 8:
                    flagged += 1
                    alerts.append(_alert("unusual_hour", "low", acct, e["ts"], "Login at an unusual hour",
                                         f"Successful login at {h:02d}:00 UTC, while this account's other {len(succ) - 1} successful logins are not within an hour of that time."))
        # --- impossible travel (country-level, tz-aware timestamps only)
        last = None
        for e in succ:
            if last and e.get("country") and last.get("country") and e["country"] != last["country"] and e.get("tz") and last.get("tz"):
                gap = _dt(e) - _dt(last)
                if gap < timedelta(hours=2):
                    alerts.append(_alert("impossible_travel", "high", acct, e["ts"], "Possible impossible travel",
                                         f"Successful logins from {last['country']} and {e['country']} only {int(gap.total_seconds() // 60)} minute(s) apart. Country-level check; VPNs or wrong IP locations can cause this.", [last["country"], e["country"]]))
            last = e
        # --- pattern shift
        if len(evs) >= 12:
            cut = int(len(evs) * 2 / 3)
            a, b = evs[:cut], evs[cut:]
            ra = sum(e["status"] == "failure" for e in a) / len(a)
            rb = sum(e["status"] == "failure" for e in b) / len(b)
            if len(b) >= 4 and rb - ra >= 0.3:
                alerts.append(_alert("pattern_shift", "medium", acct, b[0]["ts"], "Failure rate jumped recently",
                                     f"Failed logins rose from {ra:.0%} of events to {rb:.0%} in the most recent third of this account's activity."))
    # credential stuffing by IP
    by_ip = defaultdict(list)
    for e in dated:
        if e["status"] == "failure" and e.get("ip"):
            by_ip[e["ip"]].append(e)
    for ip, evs in by_ip.items():
        accts = {e.get("account") for e in evs if e.get("account")}
        if len(evs) >= 8 and len(accts) >= 3:
            alerts.append(_alert("password_spraying", "high", ", ".join(sorted(accts))[:80], evs[0]["ts"], "One IP failing against many accounts",
                                 f"{ip} had {len(evs)} failed logins across {len(accts)} accounts - a pattern seen in password spraying / credential stuffing.", [ip]))

    ml = _anomaly_model(dated, new_dev_flag, new_ctry_flag, recent_fail, min_ml)
    for a in ml.get("alerts", []):
        alerts.append(a)
    # ---- score
    score, by_type = 0, defaultdict(list)
    for a in alerts:
        by_type[a["type"]].append(a)
    for t, items in by_type.items():
        top = min(items, key=lambda a: SEV_ORDER[a["severity"]])
        cap = 10 if t == "ml_anomaly" else 40
        score += min(cap, SEV_W[top["severity"]] + 3 * (len(items) - 1))
    score = round(clamp(score))
    alerts.sort(key=lambda a: (SEV_ORDER[a["severity"]], a["ts"] or ""))

    succ_all = [e for e in events if e["status"] == "success"]
    fail_all = [e for e in events if e["status"] == "failure"]
    slim = lambda e: {k: e.get(k) for k in ("ts", "account", "ip", "country", "device", "browser")}
    days = defaultdict(lambda: [0, 0])
    heat = [[0] * 24 for _ in range(7)]
    for e in dated:
        d = _dt(e)
        if e["status"] == "success":
            days[d.date().isoformat()][0] += 1
        elif e["status"] == "failure":
            days[d.date().isoformat()][1] += 1
        heat[d.weekday()][d.hour] += 1
    loc_counts = Counter(e["country"] for e in dated if e.get("country"))
    dev_counts = Counter(" / ".join(x for x in (e.get("device"), e.get("browser")) if x) for e in dated if e.get("device") or e.get("browser"))
    recs = _recommendations({a["type"] for a in alerts}, len(events))
    return {
        "risk_score": score, "risk_level": level_from_score(score),
        "summary": {"events": len(events), "successful": len(succ_all), "failed": len(fail_all), "unknown_status": len(events) - len(succ_all) - len(fail_all),
                    "accounts": len({e.get("account") for e in events if e.get("account")}), "undated": undated,
                    "first": dated[0]["ts"] if dated else None, "last": dated[-1]["ts"] if dated else None},
        "timeline": [{"date": d, "successful": v[0], "failed": v[1]} for d, v in sorted(days.items())],
        "heatmap": {"weekdays": ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"], "rows": heat, "timezone": "UTC"},
        "successful_attempts": [slim(e) for e in reversed(succ_all[-200:])] if not dated else [slim(e) for e in sorted(succ_all, key=lambda e: e["ts"] or "", reverse=True)[:200]],
        "failed_attempts": [slim(e) for e in sorted(fail_all, key=lambda e: e["ts"] or "", reverse=True)[:200]],
        "unusual_locations": [a for a in alerts if a["type"] in ("new_location", "impossible_travel")], "location_counts": [{"country": k, "events": v} for k, v in loc_counts.most_common(15)],
        "unfamiliar_devices": [a for a in alerts if a["type"] == "new_device"], "device_counts": [{"device": k[:80], "events": v} for k, v in dev_counts.most_common(15)],
        "alerts": alerts[:300], "alert_total": len(alerts), "anomaly_model": {k: v for k, v in ml.items() if k != "alerts"},
        "recommendations": recs, "notes": notes,
        "limitations": ["This analyses only the log you provided. It is not continuous monitoring and cannot see activity outside the file.",
                        "Alerts are indicators from rules and a statistical model - they are not proof that an account was compromised.",
                        "Timestamps without a timezone are treated as UTC; country data is only as accurate as its source."],
    }


def _anomaly_model(dated, new_dev, new_ctry, recent_fail, min_ml):
    if len(dated) < min_ml:
        return {"status": "not_enough_history", "message": f"Not enough history for the anomaly model ({len(dated)} dated events; at least {min_ml} are needed). Rules only.", "alerts": []}
    try:
        from sklearn.ensemble import IsolationForest
        X = np.array([[_dt(e).hour, _dt(e).weekday(), 1 if e["status"] == "failure" else 0, recent_fail.get(e["hash"], 0),
                       new_dev.get(e["hash"], 0), new_ctry.get(e["hash"], 0)] for e in dated], dtype=float)
        model = IsolationForest(n_estimators=100, contamination=0.05, random_state=42).fit(X)
        pred, score = model.predict(X), model.score_samples(X)
    except Exception:
        log.exception("anomaly model failed")
        return {"status": "error", "message": "The anomaly model could not run; rule-based results are still valid.", "alerts": []}
    idx = [i for i in np.argsort(score) if pred[i] == -1][:10]
    out = []
    for i in idx:
        e, x = dated[i], X[i]
        bits = [f"hour {int(x[0]):02d}:00 UTC", "a failed attempt" if x[2] else "a success"]
        if x[3]:
            bits.append(f"{int(x[3])} failure(s) in the prior 10 min")
        if x[4]:
            bits.append("a new device")
        if x[5]:
            bits.append("a new country")
        out.append(_alert("ml_anomaly", "low", e.get("account") or "(no account column)", e["ts"], "Statistical anomaly (model)",
                          "This event's combination of features (" + ", ".join(bits) + ") is rare in this dataset. It is a statistical outlier, not proof of compromise."))
    return {"status": "ok", "message": f"IsolationForest ran on {len(dated)} events; the {len(out)} rarest events are listed as statistical anomalies.", "events_used": len(dated), "alerts": out}


def _recommendations(types, n):
    r = []
    if types & {"brute_force", "success_after_failures", "password_spraying"}:
        r += ["Change the password of affected accounts and make sure it is unique; enable two-step verification.", "Turn on account lockout / rate limiting and CAPTCHA on login pages you operate."]
    if types & {"new_location", "impossible_travel", "new_device"}:
        r += ["Ask the account owner whether the new location or device was them; if not, sign out all sessions and reset credentials.", "Enable login alerts for new devices and locations."]
    if "unusual_hour" in types:
        r.append("Confirm the unusual-hour logins with the account owner (shift work, travel and time zones are common innocent causes).")
    if "ml_anomaly" in types:
        r.append("Treat model anomalies as leads to review, not conclusions - check them against what you know.")
    if not types:
        r.append("No alerts were raised for this log. Keep two-step verification on and re-run with fresh logs periodically.")
    if n < 30:
        r.append("Upload a longer history (30+ events) to enable baselines and the anomaly model.")
    return r

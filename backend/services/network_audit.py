"""
Wi-Fi & Network Security Auditor.
INPUT ONLY: nothing here scans a network or connects to a router. The user types details and/or
pastes a router configuration report; we analyse exactly that. Unknown values are reported as
"not checked" - never assumed safe, and never penalised.
"""
import json
import re

from services.scoring import clamp, level_from_score

SENSITIVE_KEY = re.compile(r"pass|psk|secret|key|token|pin|credential|community", re.I)
YES = {"1", "true", "yes", "on", "enabled", "enable", "y"}
NO = {"0", "false", "no", "off", "disabled", "disable", "n", "none"}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _norm_key(k: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(k).lower()).strip("_")


def _flatten(obj, prefix=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _flatten(v, f"{prefix}_{k}" if prefix else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:200]):
            yield from _flatten(v, f"{prefix}_{i}")
    else:
        yield prefix, obj


def _pairs_from_text(text: str):
    text = text.strip()
    if text[:1] in "{[":
        try:
            return list(_flatten(json.loads(text))), "json"
        except ValueError:
            pass
    pairs = []
    for line in text.splitlines()[:5000]:
        line = line.strip()
        if not line or line[0] in "#;/":
            continue
        m = re.match(r"^([A-Za-z0-9_.\- /]+?)\s*[=:]\s*(.*)$", line)
        if m:
            pairs.append((m.group(1), m.group(2).strip().strip('"\'')))
    return pairs, "key_value"


def _tri(v):
    s = str(v).strip().lower()
    return "yes" if s in YES else "no" if s in NO else None


def _enc(v):
    s = str(v).lower()
    if "wpa3" in s and "wpa2" in s:
        return "wpa2_wpa3"
    if "wpa3" in s or "sae" in s:
        return "wpa3"
    if "wpa2" in s or "wpa-2" in s or "rsn" in s:
        return "wpa2"
    if "wpa" in s:
        return "wpa"
    if "wep" in s:
        return "wep"
    if s.strip() in ("none", "open", "disabled", "off", "no security", "nopass") or "open" in s:
        return "open"
    return None


def _cipher(v):
    s = str(v).lower()
    t, a = "tkip" in s, ("aes" in s or "ccmp" in s)
    return "tkip_aes" if t and a else "tkip" if t else "aes" if a else None


# (mapped field, key matcher, value parser)
RULES = [
    ("encryption", re.compile(r"(security_mode|encryption_mode|auth_mode|authentication|wpa_mode|wifi_security|security_type|^security$|^encryption$)"), _enc),
    ("cipher", re.compile(r"(cipher|wpa_encryption|encryption_type|encryption_algorithm)"), _cipher),
    ("wps_enabled", re.compile(r"(^|_)wps(_enabled|_mode|_status)?$"), _tri),
    ("remote_admin", re.compile(r"(remote_admin|remote_management|wan_management|remote_access|web_access_from_wan)"), _tri),
    ("upnp", re.compile(r"upnp"), _tri),
    ("guest_isolation", re.compile(r"(guest.*isolation|ap_isolation|client_isolation|isolation)"), _tri),
    ("guest_enabled", re.compile(r"guest(_network|_wifi)?(_enabled)?$"), _tri),
    ("ssid", re.compile(r"(^|_)ssid(_name)?$|wifi_name|network_name"), lambda v: str(v).strip()[:64] or None),
    ("firmware_installed", re.compile(r"(firmware|fw|sw)_?version|^firmware$"), lambda v: str(v).strip()[:40] or None),
    ("auto_update", re.compile(r"(auto(matic)?_(firmware_)?update|auto_upgrade)"), _tri),
]

DEFAULT_SSID = re.compile(r"^(tp-?link|netgear|linksys|dlink|d-link|asus|tenda|belkin|huawei|zte|jiofiber|jio|airtel|bsnl|act|xfinitywifi|att|spectrum|virgin|sky|bt-?hub|default|wifi|router|home)[-_ ]?[0-9a-f]{0,8}([-_ ](2g|5g|2\.4g|5ghz|2\.4ghz))?$", re.I)


def parse_config(text: str) -> dict:
    pairs, fmt = _pairs_from_text(text or "")
    mapped, recognized, unrecognized, ignored = {}, [], [], []
    for raw_key, val in pairs:
        key = _norm_key(raw_key)
        if not key:
            continue
        if SENSITIVE_KEY.search(key) and not re.search(r"(security|encryption)", key):
            ignored.append(raw_key[:60])  # value is never read, stored or echoed
            continue
        hit = False
        for field, rx, parser in RULES:
            if rx.search(key):
                parsed = parser(val)
                if parsed is not None and field not in mapped:
                    mapped[field] = parsed
                    recognized.append({"field": raw_key[:60], "meaning": field, "value": parsed})
                    hit = True
                    break
        if not hit:
            unrecognized.append(raw_key[:60])
    return {"format": fmt, "values": mapped, "recognized": recognized[:60], "unrecognized": unrecognized[:60],
            "ignored_sensitive": ignored[:30], "lines_read": len(pairs)}


# ------------------------------------------------------------------ devices
MAC_RE = re.compile(r"\b([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}\b|\b([0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}\b")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _mac_norm(m: str) -> str:
    h = re.sub(r"[^0-9a-f]", "", m.lower())
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


def parse_devices(text: str, limit=500):
    out = []
    for line in (text or "").splitlines()[:2000]:
        line = line.strip()
        if not line:
            continue
        mac = MAC_RE.search(line)
        ip = IP_RE.search(line)
        if not mac and not ip:
            if re.match(r"^(name|device|hostname)\b", line, re.I):
                continue  # header row
            name = line[:60]
            out.append({"name": name, "mac": None, "ip": None})
        else:
            rest = line
            for m in (mac, ip):
                if m:
                    rest = rest.replace(m.group(0), " ")
            name = re.sub(r"[,;\t|]+", " ", rest).strip()[:60] or None
            out.append({"name": name, "mac": _mac_norm(mac.group(0)) if mac else None, "ip": ip.group(0) if ip else None})
        if len(out) >= limit:
            break
    return out


def device_inventory(devices_text: str, known_text: str) -> dict:
    devices = parse_devices(devices_text)
    if not devices:
        return {"provided": False, "message": "No device information provided", "count": 0, "devices": [], "known_list_provided": bool((known_text or "").strip()), "potentially_unknown": 0}
    known = parse_devices(known_text)
    known_macs = {d["mac"] for d in known if d["mac"]}
    known_names = {d["name"].lower() for d in known if d["name"]}
    out, unknown = [], 0
    for d in devices:
        note = None
        if d["mac"] and int(d["mac"][1], 16) in (2, 6, 10, 14):
            note = "Uses a private/randomised MAC address, which can change per network - verify by name or on the device."
        if not known:
            status = "unverified"
        elif (d["mac"] and d["mac"] in known_macs) or (not d["mac"] and d["name"] and d["name"].lower() in known_names):
            status = "known"
        else:
            status = "potentially_unknown"
            unknown += 1
        out.append({**d, "status": status, "note": note})
    msg = ("Compared against the devices you marked as known." if known else
           "No known-device list was provided, so no device can be flagged as unfamiliar. Add the devices you recognise to enable that comparison.")
    return {"provided": True, "message": msg, "count": len(out), "devices": out, "known_list_provided": bool(known), "potentially_unknown": unknown}


# ------------------------------------------------------------------ checks
def _ver(v):
    parts = re.findall(r"\d+", v or "")
    return tuple(int(p) for p in parts[:6]) if parts else None


def _finding(fid, title, status, severity, points, detail, fix=None):
    return {"id": fid, "title": title, "status": status, "severity": severity, "points": points, "detail": detail, "recommendation": fix}


def audit(form: dict) -> dict:
    parsed = parse_config(form.get("config_text") or "") if (form.get("config_text") or "").strip() else None
    vals, source = {}, {}
    for f in ("encryption", "cipher", "wps_enabled", "remote_admin", "upnp", "ssid", "firmware_installed", "auto_update"):
        v = form.get(f)
        if v not in (None, "", "unknown"):
            vals[f], source[f] = v, "form"
        elif parsed and f in parsed["values"]:
            vals[f], source[f] = parsed["values"][f], "uploaded report"
    guest = form.get("guest_network")
    if guest in (None, "", "unknown") and parsed:
        pv = parsed["values"]
        if pv.get("guest_enabled") == "no":
            guest = "none"
        elif pv.get("guest_isolation") == "yes":
            guest = "isolated"
        elif pv.get("guest_isolation") == "no":
            guest = "not_isolated"
    default_admin = form.get("default_admin_changed")
    latest = (form.get("firmware_latest_known") or "").strip()[:40]

    F = []
    enc, cipher = vals.get("encryption"), vals.get("cipher")
    enc_text = {"open": "Open network (no encryption)", "wep": "WEP", "wpa": "WPA (original)", "wpa2": "WPA2", "wpa3": "WPA3", "wpa2_wpa3": "WPA2/WPA3 mixed"}
    if enc is None:
        F.append(_finding("encryption", "Wi-Fi encryption", "not_checked", "info", 0, "Encryption type was not provided or recognised, so it could not be checked.", "Enter the security mode from your router's wireless settings."))
    elif enc == "open":
        F.append(_finding("encryption", "Wi-Fi encryption", "bad", "critical", 40, "The network is open: traffic can be read by anyone in range and anyone can join.", "Enable WPA3 (or WPA2-AES) with a long passphrase in the router's wireless security settings."))
    elif enc == "wep":
        F.append(_finding("encryption", "Wi-Fi encryption", "bad", "critical", 35, "WEP is broken and can be cracked in minutes.", "Switch to WPA3 or WPA2-AES. If devices do not support it, replace them or the router."))
    elif enc == "wpa":
        F.append(_finding("encryption", "Wi-Fi encryption", "bad", "high", 25, "Original WPA is obsolete and relies on weak TKIP.", "Switch to WPA3, or WPA2 with AES."))
    else:
        F.append(_finding("encryption", "Wi-Fi encryption", "ok", "info", 0, f"{enc_text[enc]} is in use."))
    if cipher == "tkip" and enc not in ("open", "wep", None):
        F.append(_finding("cipher", "Cipher (TKIP vs AES)", "bad", "high", 15, "TKIP is deprecated and weaker than AES (CCMP).", "Set the cipher to AES / CCMP only."))
    elif cipher == "tkip_aes":
        F.append(_finding("cipher", "Cipher (TKIP vs AES)", "weak", "low", 5, "TKIP is still allowed alongside AES, which lets old devices downgrade security.", "Set the cipher to AES only if all your devices support it."))
    elif cipher == "aes":
        F.append(_finding("cipher", "Cipher (TKIP vs AES)", "ok", "info", 0, "AES (CCMP) is used."))
    else:
        F.append(_finding("cipher", "Cipher (TKIP vs AES)", "not_checked", "info", 0, "Cipher not provided or recognised."))

    wps = vals.get("wps_enabled")
    if wps == "yes":
        F.append(_finding("wps", "WPS", "bad", "high", 18, "WPS (especially PIN mode) can be brute-forced and bypasses your Wi-Fi password.", "Disable WPS in the router settings."))
    elif wps == "no":
        F.append(_finding("wps", "WPS", "ok", "info", 0, "WPS is disabled."))
    else:
        F.append(_finding("wps", "WPS", "not_checked", "info", 0, "WPS status not provided.", "Check the WPS setting on your router."))

    if default_admin == "no":
        F.append(_finding("default_admin", "Router admin credentials (self-attested)", "bad", "critical", 30, "You said the default admin username/password has not been changed. Default logins are public knowledge.", "Set a unique admin password (and username if possible). CyberShield never asks for the password itself."))
    elif default_admin == "yes":
        F.append(_finding("default_admin", "Router admin credentials (self-attested)", "ok", "info", 0, "You attest the default admin credentials were changed (not verified by CyberShield)."))
    else:
        F.append(_finding("default_admin", "Router admin credentials (self-attested)", "not_checked", "info", 0, "Not answered.", "Confirm you changed the default admin login."))

    ra = vals.get("remote_admin")
    F.append(_finding("remote_admin", "Remote administration", "bad", "high", 20, "The router admin page is reachable from the internet.", "Turn off remote/WAN management unless you truly need it, and then restrict it by IP and use HTTPS.") if ra == "yes"
             else _finding("remote_admin", "Remote administration", "ok", "info", 0, "Remote administration is off.") if ra == "no"
             else _finding("remote_admin", "Remote administration", "not_checked", "info", 0, "Not provided."))
    up = vals.get("upnp")
    F.append(_finding("upnp", "UPnP", "weak", "medium", 10, "UPnP lets devices open ports on your router automatically; malware abuses this.", "Disable UPnP unless an application needs it, and add manual port forwards instead.") if up == "yes"
             else _finding("upnp", "UPnP", "ok", "info", 0, "UPnP is off.") if up == "no"
             else _finding("upnp", "UPnP", "not_checked", "info", 0, "Not provided."))
    if guest == "not_isolated":
        F.append(_finding("guest", "Guest network isolation", "weak", "medium", 8, "Guests can reach your private devices.", "Enable client/AP isolation on the guest network."))
    elif guest == "isolated":
        F.append(_finding("guest", "Guest network isolation", "ok", "info", 0, "The guest network is isolated."))
    elif guest == "none":
        F.append(_finding("guest", "Guest network isolation", "ok", "info", 0, "No guest network is enabled."))
    else:
        F.append(_finding("guest", "Guest network isolation", "not_checked", "info", 0, "Not provided."))

    ssid = vals.get("ssid")
    if ssid and DEFAULT_SSID.match(ssid):
        F.append(_finding("ssid", "SSID looks like a factory default", "weak", "low", 4, "Default-looking names reveal the router brand or ISP, helping attackers pick known exploits (heuristic match only).", "Rename the network to something that does not identify you or the hardware."))
    elif ssid:
        F.append(_finding("ssid", "SSID", "ok", "info", 0, "The SSID does not look like a factory default (heuristic)."))
    else:
        F.append(_finding("ssid", "SSID", "not_checked", "info", 0, "SSID not provided."))

    installed = vals.get("firmware_installed")
    iv, lv = _ver(installed), _ver(latest)
    if iv and lv:
        if iv < lv:
            F.append(_finding("firmware", "Router firmware", "bad", "medium", 15, f"Installed {installed} is older than the latest version you entered ({latest}).", "Download the update from the router manufacturer's official support page and install it."))
            fw_status = {"status": "outdated", "installed": installed, "latest_known": latest, "message": f"Older than the version you entered ({latest})."}
        else:
            F.append(_finding("firmware", "Router firmware", "ok", "info", 0, f"Installed {installed} is the same as or newer than the version you entered."))
            fw_status = {"status": "up_to_date", "installed": installed, "latest_known": latest, "message": "Matches the latest version you entered."}
    else:
        why = "No installed version provided." if not iv else "No 'latest known version' entered. CyberShield does not know vendor release numbers - copy it from the manufacturer's site."
        F.append(_finding("firmware", "Router firmware", "not_checked", "info", 0, why, "Compare your version with the manufacturer's support page."))
        fw_status = {"status": "unknown", "installed": installed, "latest_known": latest or None, "message": why}
    au = vals.get("auto_update")
    F.append(_finding("auto_update", "Automatic firmware updates", "weak", "low", 6, "Automatic updates are off, so security fixes depend on you remembering.", "Enable auto-update if available, or set a reminder to check every few months.") if au == "no"
             else _finding("auto_update", "Automatic firmware updates", "ok", "info", 0, "Automatic updates are on.") if au == "yes"
             else _finding("auto_update", "Automatic firmware updates", "not_checked", "info", 0, "Not provided."))

    inv = device_inventory(form.get("devices_text") or "", form.get("known_devices_text") or "")
    if inv["potentially_unknown"]:
        F.append(_finding("devices", "Potentially unfamiliar devices", "weak", "medium", min(15, 5 * inv["potentially_unknown"]),
                          f"{inv['potentially_unknown']} listed device(s) are not in your known-device list. This is only a comparison with your own list - it does not prove an intruder.",
                          "Identify each device (check the router's client list and your own gadgets). If any is truly unknown, change the Wi-Fi password and review remote access."))

    risk = round(clamp(sum(f["points"] for f in F)))
    ran = [f for f in F if f["status"] != "not_checked"]
    skipped = [f for f in F if f["status"] == "not_checked"]
    weaknesses = sorted([f for f in F if f["status"] in ("bad", "weak")], key=lambda f: (SEV_ORDER[f["severity"]], -f["points"]))
    recs, seen = [], set()
    for f in weaknesses:
        if f["recommendation"] and f["recommendation"] not in seen:
            seen.add(f["recommendation"])
            recs.append({"severity": f["severity"], "text": f["recommendation"], "for": f["title"]})
    for f in skipped:
        if f["recommendation"] and f["recommendation"] not in seen:
            recs.append({"severity": "info", "text": f["recommendation"], "for": f["title"]})
    enc_status = {"value": enc, "label": enc_text.get(enc, "Unknown"), "cipher": cipher, "source": source.get("encryption"),
                  "status": next(f["status"] for f in F if f["id"] == "encryption")}
    wps_status = {"value": wps, "label": {"yes": "Enabled", "no": "Disabled"}.get(wps, "Unknown"), "status": next(f["status"] for f in F if f["id"] == "wps")}
    return {
        "risk_score": risk, "risk_level": level_from_score(risk), "security_score": 100 - risk,
        "score_note": f"Risk score 0 = best. Based on {len(ran)} of {len(F)} checks; checks without data were not scored and are not assumed safe.",
        "encryption_status": enc_status, "wps_status": wps_status, "firmware_status": fw_status,
        "device_info": inv, "findings": F, "weaknesses": weaknesses, "recommendations": recs,
        "checks_run": len(ran), "checks_total": len(F), "not_checked": [{"id": f["id"], "title": f["title"], "reason": f["detail"]} for f in skipped],
        "config_parse": ({k: parsed[k] for k in ("format", "recognized", "unrecognized", "ignored_sensitive", "lines_read")} if parsed else None),
        "sources": source,
        "disclaimer": "Based only on the details you entered. CyberShield did not connect to or scan your router or network.",
    }

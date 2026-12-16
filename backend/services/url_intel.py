"""
URL / Website Intelligence
---------------------------
Combines:
  1. structural heuristics            (services/url_service.py, offline)
  2. passive reputation lookups       (VirusTotal, Google Safe Browsing, URLhaus, OpenPhish)
  3. domain registration age          (RDAP)
  4. DNS resolution                   (DNS only)
  5. OPTIONAL active inspection       (redirect tracing + TLS certificate check)

SAFETY MODEL
  * We never render, execute or download page content. Redirect tracing sends
    HEAD (or body-less GET) requests with redirects disabled and closes the
    connection before reading any body.
  * Active inspection only runs for (a) known URL shorteners, because their
    destination is otherwise invisible, or (b) when the user explicitly opts in.
    Operators can disable it entirely with ALLOW_ACTIVE_URL_PROBING=false.
  * Every hop is checked by an SSRF guard: private / loopback / link-local /
    reserved addresses are never contacted.
  * A source that was not consulted is reported as such - never as "clean".
"""
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import requests

import config
from services import threat_sources as ts
from services.safe_http import is_public_host, redact, resolve
from services.scoring import clamp, level_from_score
from services.url_service import SHORTENER_DOMAINS, analyze_parsed, parse_url

UA = {"User-Agent": "CyberShieldAI-LinkInspector/2.0 (safety analysis; no content downloaded)"}
MAX_HOPS = 8


# ------------------------------------------------------------------ redirects
def trace_redirects(url: str, max_hops: int = MAX_HOPS) -> dict:
    chain, seen, current = [], set(), url
    for _ in range(max_hops + 1):
        parsed = urlparse(current)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return {"status": "stopped", "chain": chain, "final_url": current,
                    "detail": "The redirect points to something that is not a web page, so tracing stopped."}
        ok, ips, reason = is_public_host(parsed.hostname)
        if not ok:
            return {"status": "blocked", "chain": chain, "final_url": current, "detail": reason}
        if current in seen:
            return {"status": "loop", "chain": chain, "final_url": current, "detail": "The link redirects in a loop."}
        seen.add(current)
        try:
            resp = requests.head(current, headers=UA, allow_redirects=False, timeout=(4, 6), stream=True)
            if resp.status_code in (403, 405, 501):
                resp.close()
                resp = requests.get(current, headers=UA, allow_redirects=False, timeout=(4, 6), stream=True)
            code, location = resp.status_code, resp.headers.get("Location")
            resp.close()  # never read the body
        except requests.exceptions.SSLError:
            chain.append({"url": current, "status": None, "note": "TLS certificate error"})
            return {"status": "error", "chain": chain, "final_url": current, "detail": "The site's security certificate could not be verified, so tracing stopped."}
        except requests.RequestException as exc:
            chain.append({"url": current, "status": None, "note": "unreachable"})
            return {"status": "error", "chain": chain, "final_url": current, "detail": f"Could not connect to {parsed.hostname}: {redact(exc)}"}
        chain.append({"url": current, "status": code, "ips": ips})
        if code in (301, 302, 303, 307, 308) and location:
            current = urljoin(current, location)
            continue
        return {"status": "ok", "chain": chain, "final_url": current, "detail": ""}
    return {"status": "too_many", "chain": chain, "final_url": current, "detail": f"More than {max_hops} redirects - a very long chain is itself suspicious."}


# ------------------------------------------------------------------------ TLS
def ssl_info(host: str, port: int = 443) -> dict:
    ok, ips, reason = is_public_host(host)
    if not ok:
        return {"status": "blocked", "https_available": None, "detail": reason}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((ips[0], port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert, version = tls.getpeercert(), tls.version()
    except ssl.SSLCertVerificationError as exc:
        return {"status": "ok", "https_available": True, "valid": False,
                "detail": f"HTTPS is offered but the certificate failed validation: {exc.verify_message}."}
    except (ConnectionRefusedError, socket.timeout, TimeoutError):
        return {"status": "ok", "https_available": False, "valid": None, "detail": "No HTTPS service answered on port 443."}
    except (ssl.SSLError, OSError) as exc:
        return {"status": "error", "https_available": None, "valid": None, "detail": f"TLS check failed: {redact(exc)}"}

    def _name(seq):
        return {k: v for rdn in seq for (k, v) in rdn}

    not_after = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
    not_before = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notBefore"]), timezone.utc)
    now = datetime.now(timezone.utc)
    issuer, subject = _name(cert.get("issuer", [])), _name(cert.get("subject", []))
    return {
        "status": "ok", "https_available": True, "valid": True, "protocol": version,
        "issuer": issuer.get("organizationName") or issuer.get("commonName"),
        "subject": subject.get("commonName"),
        "san": [v for k, v in cert.get("subjectAltName", []) if k == "DNS"][:10],
        "not_before": not_before.isoformat(), "not_after": not_after.isoformat(),
        "days_remaining": (not_after - now).days, "cert_age_days": (now - not_before).days,
        "detail": "",
    }


# -------------------------------------------------------------- orchestration
def _reputation(url: str, host: str):
    with ThreadPoolExecutor(max_workers=4) as pool:
        futs = [pool.submit(ts.virustotal_url, url), pool.submit(ts.google_safe_browsing, url),
                pool.submit(ts.urlhaus_url, url), pool.submit(ts.openphish_url, url, host)]
        return [f.result() for f in futs]


def _age_label(days):
    if days is None:
        return None
    if days < 1:
        return "registered today"
    if days < 60:
        return f"{days} days old"
    if days < 730:
        return f"about {days // 30} months old"
    return f"about {days // 365} years old"


def analyze_url_full(raw: str, active: bool = False) -> dict:
    """Run the complete URL analysis. Raises ValueError for unusable input."""
    p = parse_url(raw)
    if "error" in p:
        raise ValueError(p["error"])
    heur = analyze_parsed(p)
    host, reg, url = p["host"], p["registered_domain"], p["url"]
    probing_allowed = config.get_bool("ALLOW_ACTIVE_URL_PROBING", True)
    is_short = heur["is_shortener"]
    do_active = probing_allowed and (active or is_short)

    with ThreadPoolExecutor(max_workers=4) as pool:
        f_rep = pool.submit(_reputation, url, host)
        f_rdap = pool.submit(ts.rdap_domain, reg) if not p["is_ip"] else None
        f_dns = pool.submit(resolve, host)
        f_red = pool.submit(trace_redirects, url) if do_active else None
        reputation, rdap, ips = f_rep.result(), (f_rdap.result() if f_rdap else None), f_dns.result()
        redirects = f_red.result() if f_red else None

    # destination after redirects: look it up too (shorteners hide the real target)
    final_rep, final_heur, final_host = None, None, host
    if redirects and redirects.get("final_url") and redirects["final_url"] != url:
        fp = parse_url(redirects["final_url"])
        if "error" not in fp:
            final_host = fp["host"]
            final_heur = analyze_parsed(fp)
            final_rep = _reputation(fp["url"], fp["host"])
            for r in final_rep:
                r["target"] = "final_destination"

    ssl_res = ssl_info(final_host) if do_active else None

    # ------------------------------------------------------------- scoring
    reasons = [{"label": f["label"], "points": f["points"], "kind": "heuristic", "source": "URL structure analysis", "explanation": f["explanation"]}
               for f in heur["findings"]]
    if final_heur:
        for f in final_heur["findings"]:
            if f["key"] != "shortener":
                reasons.append({"label": f"Destination: {f['label']}", "points": f["points"], "kind": "heuristic",
                                "source": "URL structure analysis (final destination)", "explanation": f["explanation"]})

    confirmed = []
    for r in reputation + (final_rep or []):
        where = " (final destination)" if r.get("target") == "final_destination" else ""
        if r["status"] == "ok" and r["verdict"] == "malicious":
            confirmed.append({"source": r["name"] + where, "detail": r["detail"]})
            reasons.append({"label": f"Flagged by {r['name']}{where}", "points": 60, "kind": "threat_intel", "source": r["name"], "explanation": r["detail"]})
        elif r["status"] == "ok" and r["verdict"] == "suspicious":
            reasons.append({"label": f"Suspicious per {r['name']}{where}", "points": 30, "kind": "threat_intel", "source": r["name"], "explanation": r["detail"]})

    age = rdap.get("age_days") if rdap and rdap.get("status") == "ok" else None
    if age is not None:
        if age < 30:
            reasons.append({"label": "Domain registered less than 30 days ago", "points": 30, "kind": "domain", "source": "RDAP",
                            "explanation": f"Registered {age} day(s) ago. Most phishing domains are new."})
        elif age < 90:
            reasons.append({"label": "Domain registered less than 90 days ago", "points": 15, "kind": "domain", "source": "RDAP",
                            "explanation": f"Registered {age} days ago. Newer domains carry more risk than established ones."})

    if redirects and redirects["status"] in ("ok", "too_many", "loop"):
        hops = len(redirects["chain"]) - 1
        final_reg = (parse_url(redirects["final_url"]).get("registered_domain") if redirects["final_url"] else None)
        if final_reg and final_reg != reg and not is_short:
            reasons.append({"label": "Redirects to a different website", "points": 15, "kind": "redirect", "source": "Redirect trace",
                            "explanation": f"The link ends up on “{final_reg}”, not the domain you were given."})
        if hops >= 4 or redirects["status"] in ("too_many", "loop"):
            reasons.append({"label": "Long or looping redirect chain", "points": 10, "kind": "redirect", "source": "Redirect trace",
                            "explanation": f"{max(hops, 0)} redirect hop(s) - long chains are used to evade filters."})
    if ssl_res and ssl_res.get("status") == "ok":
        if ssl_res.get("valid") is False:
            reasons.append({"label": "Invalid HTTPS certificate", "points": 25, "kind": "ssl", "source": "TLS check", "explanation": ssl_res["detail"]})
        elif ssl_res.get("https_available") is False:
            reasons.append({"label": "HTTPS not available", "points": 15, "kind": "ssl", "source": "TLS check", "explanation": ssl_res["detail"]})
        elif ssl_res.get("valid") and ssl_res.get("cert_age_days") is not None and ssl_res["cert_age_days"] < 7:
            reasons.append({"label": "Certificate issued within the last week", "points": 5, "kind": "ssl", "source": "TLS check",
                            "explanation": "Very new certificates are common on freshly created scam sites (and also on legitimate new sites)."})

    score = clamp(sum(r["points"] for r in reasons))
    if confirmed:
        score = max(score, 90)  # a listing by a threat-intel provider is strong evidence
    score = round(score)
    level = level_from_score(score)

    # ------------------------------------------------------ report assembly
    checks = _security_checks(p, heur, ssl_res, redirects, do_active, probing_allowed, active, is_short)
    not_checked = [{"name": r["name"], "reason": r["detail"]} for r in reputation if r["status"] != "ok"]
    if not do_active:
        not_checked.append({"name": "Redirect trace and TLS certificate", "reason": (
            "Disabled by the server operator (ALLOW_ACTIVE_URL_PROBING=false)." if not probing_allowed
            else "Not run - tick “Allow CyberShield to contact the site” to enable. The site is never opened or rendered.")})
    if rdap is None:
        not_checked.append({"name": "Domain registration age", "reason": "Not applicable to a raw IP address."})
    elif rdap.get("status") != "ok":
        not_checked.append({"name": "Domain registration age", "reason": rdap.get("detail", "Unavailable")})

    domain_info = {
        "host": host, "registered_domain": reg, "subdomain": p["subdomain"], "suffix": p["suffix"], "is_ip": p["is_ip"],
        "resolved_ips": ips, "dns_resolves": bool(ips),
        "registration": ({**rdap, "age_label": _age_label(age)} if rdap else None),
    }
    explanation = _explain(level, reasons, confirmed, not_checked)
    all_rep = reputation + (final_rep or [])
    url_report = {
        "target": {"input": p["input"], "normalized_url": url, "scheme_provided": p["scheme_provided"], "is_shortener": is_short},
        "domain_info": domain_info,
        "reputation": all_rep,
        "threats": confirmed,
        "redirects": ({**redirects, "performed": True} if redirects else
                      {"performed": False, "status": "skipped", "chain": [], "final_url": None,
                       "detail": "Redirects were not followed (the site was not contacted)."}),
        "ssl": ssl_res or {"status": "skipped", "detail": "The TLS certificate was not inspected (the site was not contacted)."},
        "checks": checks,
        "score_reasons": reasons,
        "coverage": {"not_checked": not_checked},
        "final_risk": {"score": score, "level": level},
    }
    return {
        "risk_score": score, "risk_level": level, "is_scam": score > 50,
        "scam_type": "Malicious / phishing website (listed by threat intelligence)" if confirmed else
                     ("Suspicious Website" if score > 50 else "No major red flags found"),
        "confidence": score,
        "explanation": explanation,
        "detected_tactics": [],
        "risk_indicators": [{"key": f"r{i}", "label": r["label"], "explanation": r["explanation"]} for i, r in enumerate(reasons)],
        "recommended_action": _actions(level),
        "similar_examples": [],
        "input_type": "url",
        "extracted_entities": {"domain": host, "is_https": p["is_https"], "urls": [url]},
        "url_report": url_report,
        "threat_intel": all_rep,
        "limitations": _limitations(),
    }


def _security_checks(p, heur, ssl_res, redirects, do_active, probing_allowed, active_requested, is_short):
    def c(key, label, status, detail):
        return {"key": key, "label": label, "status": status, "detail": detail}
    out = []
    if p["scheme_provided"]:
        out.append(c("scheme", "Link uses HTTPS", "pass" if p["is_https"] else "fail",
                     "The link itself uses https://." if p["is_https"] else "The link itself uses plain http://."))
    else:
        out.append(c("scheme", "Link uses HTTPS", "unknown", "No scheme was typed, so this was not judged."))
    if ssl_res and ssl_res.get("status") == "ok":
        if ssl_res.get("valid"):
            out.append(c("cert", "Valid TLS certificate", "pass",
                         f"Issued by {ssl_res.get('issuer') or 'unknown'} to {ssl_res.get('subject') or 'unknown'}; {ssl_res.get('days_remaining')} days remaining."))
        elif ssl_res.get("valid") is False:
            out.append(c("cert", "Valid TLS certificate", "fail", ssl_res["detail"]))
        else:
            out.append(c("cert", "HTTPS available", "fail", ssl_res["detail"]))
    else:
        out.append(c("cert", "Valid TLS certificate", "skipped", (ssl_res or {}).get("detail") or "Not inspected (site not contacted)."))
    if redirects:
        out.append(c("redirects", "Redirect chain", "pass" if redirects["status"] == "ok" and len(redirects["chain"]) <= 2 else "warn",
                     redirects.get("detail") or f"{max(len(redirects['chain']) - 1, 0)} redirect(s) followed."))
    else:
        out.append(c("redirects", "Redirect chain", "skipped", "Not followed (site not contacted)."))
    out.append(c("shortener", "Not a URL shortener", "fail" if is_short else "pass",
                 "This is a link-shortening service; the real destination is shown under Redirects." if is_short else "Not a known shortener."))
    brand = [f for f in heur["findings"] if f["key"] in ("brand_impersonation", "typosquatting", "brand_in_path", "punycode")]
    out.append(c("brand", "No brand impersonation", "fail" if brand else "pass", brand[0]["explanation"] if brand else "No look-alike of a well-known brand was found in our list."))
    return out


def _explain(level, reasons, confirmed, not_checked):
    if confirmed:
        names = ", ".join(c["source"] for c in confirmed)
        return f"Confirmed by threat intelligence: this URL is listed by {names}. Treat it as dangerous and do not open it."
    if not reasons:
        base = "No warning signs were found in the URL structure or the reputation sources that were available."
    else:
        top = sorted(reasons, key=lambda r: -r["points"])[:3]
        base = "Risk factors found: " + "; ".join(r["label"].lower() for r in top) + "."
    if not_checked:
        base += f" Note: {len(not_checked)} check(s) could not be completed (see “Checks not performed”), so this result is less certain."
    return base + " A low score is not a guarantee of safety."


def _actions(level):
    common = ["Type the official website address into your browser yourself instead of using this link.",
              "Never enter passwords, card details, UPI PIN or OTP on a site you reached through an unsolicited message."]
    if level in ("high", "critical"):
        return ["Do not open this link.", *common, "Report the link to your bank or cybercrime.gov.in (1930) if you received it as part of a scam."]
    if level == "medium":
        return ["Be cautious: verify the sender through another channel before opening.", *common]
    return ["No strong warning signs, but stay alert to unexpected requests.", *common]


def _limitations():
    return [
        "Structural checks are heuristics and can produce false positives and false negatives.",
        "“Not listed” in a threat database means it has not been reported there - it does not prove a site is safe.",
        "New phishing sites often take hours or days to appear in reputation databases.",
        "The site's content was never opened or rendered, so page-level scams cannot be assessed.",
    ]

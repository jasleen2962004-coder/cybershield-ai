"""
Website Security Configuration Auditor - read-only checks of the USER'S OWN site.
Safety: is_public_host() on the host and on every redirect hop, <=3 redirects, one HEAD (http://) and one
homepage GET over HTTPS, short timeouts, no crawling / fuzzing / payloads / port scanning.
A check that cannot run is "not_checked" - never "pass".
"""
import logging
import re
import socket
import ssl
import time
from urllib.parse import urljoin, urlparse

import requests
import tldextract

from services.safe_http import is_public_host, redact
from services.scoring import clamp, level_from_score

log = logging.getLogger("cybershield.site_audit")
_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
UA = {"User-Agent": "CyberShield-SiteAudit/1.0 (read-only configuration check requested by the site owner)"}
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
MAX_REDIRECTS = 3


class AuditError(ValueError):
    pass


def normalize_domain(raw: str) -> str:
    s = (raw or "").strip().lower()
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s).split("/")[0].split("?")[0].split("#")[0]
    if ":" in s or "@" in s:
        raise AuditError("Enter only a domain name such as example.com (no port, credentials or IP address).")
    s = s.rstrip(".")
    if not DOMAIN_RE.match(s) or s == "localhost":
        raise AuditError("That does not look like a valid public domain name.")
    return s


def F(fid, category, title, status, severity, points, detail, value=None):
    return {"id": fid, "category": category, "title": title, "status": status, "severity": severity, "points": points if status in ("fail", "warn") else 0, "detail": detail, "value": value}


NC = "could not be checked"

# ------------------------------------------------------------------ TLS
def tls_probe(host: str, ip: str) -> dict:
    out = {"status": "ok", "protocol": None, "cipher": None, "valid": None, "issuer": None, "subject": None, "not_before": None,
           "not_after": None, "days_left": None, "san": [], "error": None, "cert_details_available": False}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((ip, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                out["protocol"], out["cipher"] = s.version(), (s.cipher() or [None])[0]
                cert = s.getpeercert()
                out["valid"], out["cert_details_available"] = True, True
                _fill_cert(out, cert)
        return out
    except ssl.SSLCertVerificationError as exc:
        out["valid"], out["error"] = False, f"Certificate did not validate: {exc.verify_message or 'verification failed'}"
    except (ssl.SSLError, OSError, socket.timeout) as exc:
        return {**out, "status": "unreachable", "error": redact(exc)}
    try:  # certificate is invalid: still report protocol + cipher (certificate details cannot be read unverified without extra libs)
        c2 = ssl.create_default_context()
        c2.check_hostname, c2.verify_mode = False, ssl.CERT_NONE
        with socket.create_connection((ip, 443), timeout=5) as sock:
            with c2.wrap_socket(sock, server_hostname=host) as s:
                out["protocol"], out["cipher"] = s.version(), (s.cipher() or [None])[0]
    except (ssl.SSLError, OSError):
        pass
    return out


def _fill_cert(out, cert):
    def flat(rdn):
        return {k: v for part in rdn for k, v in part}
    iss, sub = flat(cert.get("issuer", ())), flat(cert.get("subject", ()))
    out["issuer"] = iss.get("organizationName") or iss.get("commonName")
    out["subject"] = sub.get("commonName")
    out["not_before"], out["not_after"] = cert.get("notBefore"), cert.get("notAfter")
    out["san"] = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:30]
    if cert.get("notAfter"):
        out["days_left"] = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)


# ------------------------------------------------------------------ HTTP
def _guard(host):
    ok, ips, reason = is_public_host(host)
    if not ok:
        raise AuditError(reason or "Host is not a public address.")
    return ips


def http_redirect_probe(host: str) -> dict:
    """One HEAD to http://host/ - not followed. Is it redirected to https?"""
    try:
        _guard(host)
        r = requests.head(f"http://{host}/", allow_redirects=False, timeout=(4, 5), headers=UA)
    except AuditError as exc:
        return {"status": "blocked", "detail": str(exc)}
    except requests.RequestException as exc:
        return {"status": "no_response", "detail": redact(exc)}
    loc = r.headers.get("Location", "")
    r.close()
    if r.status_code in (301, 302, 303, 307, 308) and loc.lower().startswith("https://"):
        return {"status": "redirects", "code": r.status_code, "location_host": urlparse(loc).hostname, "permanent": r.status_code in (301, 308)}
    if r.status_code in (301, 302, 303, 307, 308):
        return {"status": "redirects_not_https", "code": r.status_code, "detail": "Redirects, but not to an https:// address."}
    if r.status_code in (405, 501):
        return {"status": "head_unsupported", "code": r.status_code}
    return {"status": "serves_http", "code": r.status_code}


def https_get(host: str) -> dict:
    """One homepage GET over HTTPS, following at most 3 redirects, each hop re-validated."""
    url, hops, cookies = f"https://{host}/", [], []
    for i in range(MAX_REDIRECTS + 1):
        p = urlparse(url)
        try:
            _guard(p.hostname)
            r = requests.get(url, allow_redirects=False, timeout=(5, 8), headers=UA, stream=True)
        except AuditError as exc:
            return {"status": "blocked", "detail": str(exc), "hops": hops}
        except requests.RequestException as exc:
            return {"status": "error", "detail": redact(exc), "hops": hops}
        try:
            raw = r.raw.headers.getlist("Set-Cookie") if hasattr(r.raw.headers, "getlist") else ([r.headers["Set-Cookie"]] if "Set-Cookie" in r.headers else [])
            cookies += list(raw)
            hops.append({"url": f"{p.scheme}://{p.hostname}{p.path or '/'}", "status_code": r.status_code})
            headers = {k.lower(): v for k, v in r.headers.items()}
            if r.status_code in (301, 302, 303, 307, 308) and headers.get("location"):
                if i == MAX_REDIRECTS:
                    return {"status": "too_many_redirects", "hops": hops, "detail": f"More than {MAX_REDIRECTS} redirects - stopped."}
                url = urljoin(url, headers["location"])
                if urlparse(url).scheme not in ("http", "https"):
                    return {"status": "error", "hops": hops, "detail": "Redirect to a non-web scheme - stopped."}
                continue
            return {"status": "ok", "headers": headers, "cookies": cookies, "hops": hops, "final_host": p.hostname, "status_code": r.status_code, "final_scheme": p.scheme}
        finally:
            r.close()
    return {"status": "error", "hops": hops, "detail": "Unexpected redirect handling state."}


# ------------------------------------------------------------------ header / cookie analysis
def analyze_headers(h: dict, https: bool):
    rows, F_ = [], []

    def row(name, value, fid):
        rows.append({"header": name, "present": value is not None, "value": (value or "")[:300], "finding": fid})

    hsts = h.get("strict-transport-security")
    row("Strict-Transport-Security", hsts, "hsts")
    if not https:
        F_.append(F("hsts", "headers", "HSTS", "not_checked", "info", 0, f"The HTTPS response could not be read, so HSTS {NC}."))
    elif not hsts:
        F_.append(F("hsts", "headers", "HSTS missing", "fail", "medium", 10, "Strict-Transport-Security is not set, so browsers may still try plain HTTP first and downgrade attacks are easier."))
    else:
        m = re.search(r"max-age=(\d+)", hsts, re.I)
        age = int(m.group(1)) if m else 0
        issues, pts = [], 0
        if age < 15552000:
            issues.append(f"max-age is {age}s (recommended >= 31536000)"); pts += 4
        if "includesubdomains" not in hsts.lower():
            issues.append("includeSubDomains is absent"); pts += 2
        preload = "preload" in hsts.lower()
        F_.append(F("hsts", "headers", "HSTS", "warn" if issues else "pass", "low", pts, ("; ".join(issues) if issues else "HSTS is set with a long max-age and includeSubDomains.") + (" Preload flag present." if preload else " Preload flag not set (optional)."), hsts[:200]))

    csp = h.get("content-security-policy")
    row("Content-Security-Policy", csp, "csp")
    if not https:
        F_.append(F("csp", "headers", "CSP", "not_checked", "info", 0, f"CSP {NC}."))
    elif not csp:
        ro = h.get("content-security-policy-report-only")
        F_.append(F("csp", "headers", "CSP missing", "fail", "medium", 12, "No enforced Content-Security-Policy" + (" (a report-only policy exists but does not block anything)." if ro else ". CSP is the main browser-side defence against XSS.")))
    else:
        directives = {d.strip().split(" ")[0].lower(): d.strip() for d in csp.split(";") if d.strip()}
        script = directives.get("script-src") or directives.get("default-src") or ""
        issues, pts = [], 0
        if "'unsafe-inline'" in script and not re.search(r"'nonce-|'sha(256|384|512)-", script):
            issues.append("script sources allow 'unsafe-inline'"); pts += 8
        if "'unsafe-eval'" in script:
            issues.append("script sources allow 'unsafe-eval'"); pts += 6
        if re.search(r"(^|\s)(\*|https?:|data:)(\s|$)", script):
            issues.append("script sources contain a wildcard or whole-scheme source"); pts += 6
        if not (directives.get("script-src") or directives.get("default-src")):
            issues.append("no script-src or default-src restricts scripts"); pts += 5
        F_.append(F("csp", "headers", "CSP", "warn" if issues else "pass", "medium", min(pts, 14), ("; ".join(issues) if issues else "An enforced CSP restricts script sources.") , csp[:300]))

    xfo, fa = h.get("x-frame-options"), (csp and re.search(r"frame-ancestors\s+[^;]+", csp, re.I))
    row("X-Frame-Options / frame-ancestors", xfo or (fa.group(0) if fa else None), "framing")
    if not https:
        F_.append(F("framing", "headers", "Clickjacking protection", "not_checked", "info", 0, f"Framing protection {NC}."))
    elif xfo or fa:
        F_.append(F("framing", "headers", "Clickjacking protection", "pass", "low", 0, "Framing is restricted.", xfo or fa.group(0)))
    else:
        F_.append(F("framing", "headers", "Clickjacking protection missing", "fail", "low", 6, "Neither X-Frame-Options nor CSP frame-ancestors is set, so other sites may embed yours in a frame."))

    xc = h.get("x-content-type-options")
    row("X-Content-Type-Options", xc, "xcto")
    F_.append(F("xcto", "headers", "X-Content-Type-Options", "not_checked", "info", 0, f"{NC.capitalize()}.") if not https else
              F("xcto", "headers", "X-Content-Type-Options", "pass", "low", 0, "nosniff is set.", xc) if xc and xc.lower().strip() == "nosniff" else
              F("xcto", "headers", "X-Content-Type-Options missing", "fail", "low", 5, "Without 'nosniff' browsers may guess content types, which can turn uploads into scripts."))
    rp = h.get("referrer-policy")
    row("Referrer-Policy", rp, "referrer")
    F_.append(F("referrer", "headers", "Referrer-Policy", "not_checked", "info", 0, f"{NC.capitalize()}.") if not https else
              F("referrer", "headers", "Referrer-Policy missing", "fail", "low", 4, "Full URLs (which can contain tokens) may leak to other sites in the Referer header.") if not rp else
              F("referrer", "headers", "Referrer-Policy unsafe", "warn", "low", 3, "'unsafe-url' sends the full URL everywhere.", rp) if rp.strip().lower() == "unsafe-url" else
              F("referrer", "headers", "Referrer-Policy", "pass", "low", 0, "Referrer-Policy is set.", rp))
    pp = h.get("permissions-policy")
    row("Permissions-Policy", pp, "permissions")
    F_.append(F("permissions", "headers", "Permissions-Policy", "not_checked", "info", 0, f"{NC.capitalize()}.") if not https else
              F("permissions", "headers", "Permissions-Policy missing", "fail", "low", 3, "Powerful browser features (camera, microphone, geolocation...) are not explicitly restricted.") if not pp else
              F("permissions", "headers", "Permissions-Policy", "pass", "low", 0, "Permissions-Policy is set.", pp[:200]))
    return rows, F_


def analyze_cookies(raw_cookies: list):
    rows, pts, findings = [], 0, []
    for c in raw_cookies[:30]:
        parts = [p.strip() for p in c.split(";")]
        name = parts[0].split("=", 1)[0][:60]  # the value is deliberately dropped
        attrs = {p.split("=", 1)[0].lower(): (p.split("=", 1)[1] if "=" in p else True) for p in parts[1:]}
        samesite = str(attrs.get("samesite", "")).lower() or None
        secure, httponly = "secure" in attrs, "httponly" in attrs
        issues = []
        if not secure:
            issues.append("missing Secure"); pts += 6
        if not httponly:
            issues.append("missing HttpOnly (fine only if scripts must read it)"); pts += 3
        if not samesite:
            issues.append("missing SameSite"); pts += 3
        elif samesite == "none" and not secure:
            issues.append("SameSite=None requires Secure"); pts += 4
        rows.append({"name": name, "secure": secure, "httponly": httponly, "samesite": samesite, "issues": issues})
    pts = min(pts, 15)
    if not raw_cookies:
        findings.append(F("cookies", "cookies", "Cookies", "pass", "low", 0, "The homepage response sets no cookies. Cookies set on other pages or after login were not checked."))
    elif any(r["issues"] for r in rows):
        findings.append(F("cookies", "cookies", "Cookie attributes", "fail", "medium", pts, f"{sum(1 for r in rows if r['issues'])} of {len(rows)} cookie(s) lack recommended attributes."))
    else:
        findings.append(F("cookies", "cookies", "Cookie attributes", "pass", "low", 0, "All cookies set on the homepage have Secure, HttpOnly and SameSite."))
    return rows, findings


# ------------------------------------------------------------------ DNS
def _dns_query(name: str, rdtype: str):
    """Returns list of text records; [] when the name exists without that record; raises on resolver failure."""
    import dns.exception
    import dns.resolver
    res = dns.resolver.Resolver()
    res.lifetime = res.timeout = 4.0
    try:
        return [r.to_text() for r in res.resolve(name, rdtype)]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return []
    except (dns.exception.Timeout, dns.resolver.NoNameservers, dns.exception.DNSException) as exc:
        raise RuntimeError(type(exc).__name__)


def dns_checks(domain: str):
    reg = _extract(domain).registered_domain or domain
    rows, F_ = [], []

    def q(name, t):
        try:
            return _dns_query(name, t), None
        except RuntimeError as exc:
            return None, str(exc)

    mx, err = q(reg, "MX")
    if err:
        rows.append({"check": "MX", "status": "not_checked", "detail": f"MX lookup {NC} ({err}).", "records": []})
        F_.append(F("mx", "dns", "MX records", "not_checked", "info", 0, f"MX lookup {NC}."))
    else:
        rows.append({"check": "MX", "status": "pass" if mx else "info", "detail": "Mail servers published." if mx else "No MX records - the domain does not receive email.", "records": mx[:5]})
        F_.append(F("mx", "dns", "MX records", "pass", "info", 0, "Mail servers published." if mx else "No MX records (the domain does not receive email)."))
    has_mail = bool(mx)

    txt, err = q(reg, "TXT")
    if err:
        rows.append({"check": "SPF", "status": "not_checked", "detail": f"SPF lookup {NC} ({err}).", "records": []})
        F_.append(F("spf", "dns", "SPF", "not_checked", "info", 0, f"SPF lookup {NC}."))
    else:
        spf = [t.strip('"') for t in txt if "v=spf1" in t.lower()]
        if not spf:
            sev, pts = ("medium", 6) if has_mail else ("low", 3)
            rows.append({"check": "SPF", "status": "fail", "detail": "No SPF record - others can more easily forge email from this domain.", "records": []})
            F_.append(F("spf", "dns", "SPF missing", "fail", sev, pts, "No SPF record; receiving servers cannot verify which servers may send mail for the domain."))
        else:
            rec = spf[0]
            weak = "+all" in rec.lower() or rec.lower().rstrip().endswith(" all") and "-all" not in rec.lower() and "~all" not in rec.lower() and "?all" not in rec.lower()
            soft = "?all" in rec.lower()
            status = "fail" if weak else "warn" if soft else "pass"
            detail = "SPF allows ANY server to send (+all)." if weak else "SPF uses ?all (neutral) which gives no protection." if soft else "SPF record present."
            rows.append({"check": "SPF", "status": status, "detail": detail, "records": [rec[:200]]})
            F_.append(F("spf", "dns", "SPF", status, "high" if weak else "low", 10 if weak else 3 if soft else 0, detail, rec[:200]))

    dm, err = q("_dmarc." + reg, "TXT")
    if err:
        rows.append({"check": "DMARC", "status": "not_checked", "detail": f"DMARC lookup {NC} ({err}).", "records": []})
        F_.append(F("dmarc", "dns", "DMARC", "not_checked", "info", 0, f"DMARC lookup {NC}."))
    else:
        recs = [t.strip('"') for t in dm if "v=dmarc1" in t.lower()]
        if not recs:
            rows.append({"check": "DMARC", "status": "fail", "detail": "No DMARC record.", "records": []})
            F_.append(F("dmarc", "dns", "DMARC missing", "fail", "medium", 8 if has_mail else 4, "Without DMARC, receivers have no policy for spoofed mail and you get no abuse reports."))
        else:
            pol = re.search(r"\bp=(\w+)", recs[0], re.I)
            p = pol.group(1).lower() if pol else "none"
            if p == "none":
                rows.append({"check": "DMARC", "status": "warn", "detail": "DMARC policy is p=none (monitoring only).", "records": [recs[0][:200]]})
                F_.append(F("dmarc", "dns", "DMARC policy is monitor-only", "warn", "low", 4, "p=none reports spoofing but does not block it. Move to quarantine/reject once reports look clean.", recs[0][:200]))
            else:
                rows.append({"check": "DMARC", "status": "pass", "detail": f"DMARC enforced with p={p}.", "records": [recs[0][:200]]})
                F_.append(F("dmarc", "dns", "DMARC", "pass", "low", 0, f"DMARC policy p={p}.", recs[0][:200]))

    caa, err = q(reg, "CAA")
    if err:
        rows.append({"check": "CAA", "status": "not_checked", "detail": f"CAA lookup {NC} ({err}).", "records": []})
        F_.append(F("caa", "dns", "CAA", "not_checked", "info", 0, f"CAA lookup {NC}."))
    elif caa:
        rows.append({"check": "CAA", "status": "pass", "detail": "CAA restricts which CAs may issue certificates.", "records": caa[:5]})
        F_.append(F("caa", "dns", "CAA", "pass", "low", 0, "CAA present."))
    else:
        rows.append({"check": "CAA", "status": "fail", "detail": "No CAA record - any certificate authority may issue certificates for the domain.", "records": []})
        F_.append(F("caa", "dns", "CAA missing", "fail", "low", 3, "No CAA record; any CA can issue certificates for this domain."))

    ds, err = q(reg, "DS")
    if err:
        rows.append({"check": "DNSSEC", "status": "not_checked", "detail": f"DNSSEC lookup {NC} ({err}).", "records": []})
        F_.append(F("dnssec", "dns", "DNSSEC", "not_checked", "info", 0, f"DNSSEC lookup {NC}."))
    elif ds:
        rows.append({"check": "DNSSEC", "status": "pass", "detail": "A DS record exists at the parent zone (DNSSEC delegation present). CyberShield checks presence only, not full chain validation.", "records": ds[:2]})
        F_.append(F("dnssec", "dns", "DNSSEC", "pass", "low", 0, "DS record present (presence check only)."))
    else:
        rows.append({"check": "DNSSEC", "status": "warn", "detail": "No DS record found - DNSSEC does not appear to be enabled.", "records": []})
        F_.append(F("dnssec", "dns", "DNSSEC not detected", "warn", "low", 2, "No DS record at the parent zone; DNS answers are not cryptographically signed."))
    return reg, rows, F_


# ------------------------------------------------------------------ fixes
FIXES = {
    "https": ("Serve the site over HTTPS with a valid certificate and redirect all HTTP traffic to it.",
              {"nginx": "server {\n  listen 80;\n  server_name example.com www.example.com;\n  return 301 https://$host$request_uri;\n}", "apache": "<VirtualHost *:80>\n  ServerName example.com\n  Redirect permanent / https://example.com/\n</VirtualHost>",
               "express": "app.use((req, res, next) => req.secure ? next() : res.redirect(301, 'https://' + req.headers.host + req.url));  // set app.set('trust proxy', 1) behind a proxy"}),
    "tls": ("Allow only TLS 1.2 and 1.3 and renew certificates before they expire (Let's Encrypt/certbot can automate it).",
            {"nginx": "ssl_protocols TLSv1.2 TLSv1.3;\nssl_prefer_server_ciphers off;", "apache": "SSLProtocol -all +TLSv1.2 +TLSv1.3", "express": "// Node: https.createServer({ minVersion: 'TLSv1.2', key, cert }, app)"}),
    "hsts": ("HSTS tells browsers to use HTTPS only for your domain. Set max-age to at least one year once you are sure all subdomains support HTTPS.",
             {"nginx": 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;', "apache": 'Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"', "express": "const helmet = require('helmet');\napp.use(helmet.hsts({ maxAge: 31536000, includeSubDomains: true }));"}),
    "csp": ("CSP limits where scripts, styles and frames may load from, which blunts XSS. Start in Report-Only mode, then enforce. Prefer nonces/hashes over 'unsafe-inline'.",
            {"nginx": "add_header Content-Security-Policy \"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'\" always;", "apache": "Header always set Content-Security-Policy \"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'\"", "express": "app.use(helmet.contentSecurityPolicy({ directives: { defaultSrc: [\"'self'\"], scriptSrc: [\"'self'\"], objectSrc: [\"'none'\"], frameAncestors: [\"'self'\"] } }));"}),
    "framing": ("Stop other sites from framing your pages (clickjacking).",
                {"nginx": 'add_header X-Frame-Options "SAMEORIGIN" always;', "apache": 'Header always set X-Frame-Options "SAMEORIGIN"', "express": "app.use(helmet.frameguard({ action: 'sameorigin' }));  // or CSP frame-ancestors"}),
    "xcto": ("Prevents browsers from MIME-sniffing responses into executable types.",
             {"nginx": 'add_header X-Content-Type-Options "nosniff" always;', "apache": 'Header always set X-Content-Type-Options "nosniff"', "express": "app.use(helmet.noSniff());"}),
    "referrer": ("Limits how much of your URL is sent to other sites.",
                 {"nginx": 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;', "apache": 'Header always set Referrer-Policy "strict-origin-when-cross-origin"', "express": "app.use(helmet.referrerPolicy({ policy: 'strict-origin-when-cross-origin' }));"}),
    "permissions": ("Disable browser features your site does not use.",
                    {"nginx": 'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;', "apache": 'Header always set Permissions-Policy "camera=(), microphone=(), geolocation=()"', "express": "app.use((req, res, next) => { res.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()'); next(); });"}),
    "cookies": ("Session cookies should be Secure (HTTPS only), HttpOnly (not readable by scripts) and SameSite (limits cross-site sending).",
                {"nginx": "proxy_cookie_flags ~ secure httponly samesite=lax;   # nginx >= 1.19.3", "apache": 'Header edit Set-Cookie ^(.*)$ "$1; Secure; HttpOnly; SameSite=Lax"', "express": "res.cookie('sid', token, { secure: true, httpOnly: true, sameSite: 'lax' });"}),
    "spf": ("SPF lists the servers allowed to send mail for your domain. Replace the include with your real mail provider; use -all once complete.",
            {"dns": 'example.com.  TXT  "v=spf1 include:_spf.your-mail-provider.com -all"'}),
    "dmarc": ("DMARC tells receivers what to do with spoofed mail. Start with p=none to collect reports, then move to quarantine and reject.",
              {"dns": '_dmarc.example.com.  TXT  "v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@example.com"'}),
    "caa": ("CAA restricts which certificate authorities may issue certificates for you.",
            {"dns": 'example.com.  CAA  0 issue "letsencrypt.org"'}),
    "dnssec": ("Enable DNSSEC at your DNS host and add the DS record at your registrar.", {"dns": "# Enable DNSSEC signing in your DNS provider, then publish the DS record they give you at the registrar."}),
}
FIX_FOR = {"https_redirect": "https", "https_available": "https", "tls_version": "tls", "cert_valid": "tls", "cert_expiry": "tls"}


def run_audit(domain: str) -> dict:
    ips = _guard(domain)  # raises AuditError if private / non-resolving
    findings, limits = [], []
    # ---- TLS
    tls = tls_probe(domain, ips[0])
    https_ok = tls["status"] == "ok"
    if tls["status"] == "unreachable":
        findings.append(F("https_available", "https", "HTTPS not available", "fail", "critical", 40, f"Could not complete a TLS connection on port 443 ({tls['error']})."))
        findings.append(F("tls_version", "tls", "TLS version", "not_checked", "info", 0, f"TLS version {NC} because HTTPS is unreachable."))
    else:
        findings.append(F("https_available", "https", "HTTPS available", "pass", "low", 0, "A TLS connection on port 443 succeeded."))
        if tls["valid"] is False:
            findings.append(F("cert_valid", "tls", "Certificate invalid", "fail", "critical", 35, tls["error"]))
            https_ok = False
        elif tls["days_left"] is not None:
            d = tls["days_left"]
            findings.append(F("cert_expiry", "tls", "Certificate expiry", "fail" if d < 0 else "warn" if d < 14 else "pass", "high" if d < 14 else "low", 30 if d < 0 else 12 if d < 14 else 0,
                              f"Certificate {'expired ' + str(-d) + ' day(s) ago' if d < 0 else 'expires in ' + str(d) + ' day(s)'}.", tls["not_after"]))
        proto = tls["protocol"] or ""
        findings.append(F("tls_version", "tls", "TLS protocol version", "fail" if proto in ("TLSv1", "TLSv1.1", "SSLv3") else "pass" if proto in ("TLSv1.2", "TLSv1.3") else "not_checked", "high", 15,
                          f"Negotiated {proto or 'unknown'}." + (" Obsolete protocol." if proto in ("TLSv1", "TLSv1.1", "SSLv3") else " This is the version negotiated by this client only; it does not list every version the server accepts."), proto))
    # ---- HTTP -> HTTPS
    hp = http_redirect_probe(domain)
    msg = {"redirects": ("pass", 0, "HTTP requests are redirected to HTTPS" + (" (permanent redirect)." if hp.get("permanent") else " with a temporary redirect; prefer 301/308.")),
           "redirects_not_https": ("fail", 12, hp.get("detail", "")), "serves_http": ("fail", 15, "The site serves content over plain HTTP instead of redirecting to HTTPS."),
           "no_response": ("not_checked", 0, f"Port 80 did not answer, so the redirect {NC} (acceptable if the site is HTTPS-only)."),
           "head_unsupported": ("not_checked", 0, f"The server rejected HEAD requests, so the redirect {NC} (no extra request was made)."),
           "blocked": ("not_checked", 0, f"HTTP redirect {NC}: {hp.get('detail', '')}")}[hp["status"]]
    findings.append(F("https_redirect", "https", "HTTP to HTTPS redirect", msg[0], "high", msg[1], msg[2]))
    # ---- headers + cookies
    page = https_get(domain) if tls["status"] == "ok" else {"status": "skipped", "detail": "HTTPS unreachable"}
    if page["status"] == "ok":
        rows, hf = analyze_headers(page["headers"], True)
        crows, cf = analyze_cookies(page["cookies"])
        findings += hf + cf
    else:
        limits.append(f"Homepage GET over HTTPS {NC}: {page.get('detail', page['status'])}. Headers and cookies were not assessed.")
        rows, hf = analyze_headers({}, False)
        crows, cf = [], [F("cookies", "cookies", "Cookies", "not_checked", "info", 0, f"Cookie attributes {NC}.")]
        findings += hf + cf
    # ---- DNS
    reg, dns_rows, df = dns_checks(domain)
    findings += df
    score = round(clamp(sum(f["points"] for f in findings)))
    failing = [f for f in findings if f["status"] in ("fail", "warn")]
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    failing.sort(key=lambda f: (order[f["severity"]], -f["points"]))
    fixes = []
    for f in failing:
        key = FIX_FOR.get(f["id"], f["id"])
        if key in FIXES and key not in [x["fix_key"] for x in fixes]:
            expl, snip = FIXES[key]
            fixes.append({"fix_key": key, "for": f["title"], "severity": f["severity"], "finding": f["detail"], "explanation": expl, "snippets": snip})
    return {
        "domain": domain, "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "dns_domain": reg,
        "risk_score": score, "risk_level": level_from_score(score),
        "https_status": {"available": tls["status"] == "ok", "redirect": hp["status"], "redirect_detail": msg[2], "hops": page.get("hops", []) if isinstance(page, dict) else []},
        "tls_info": tls, "headers": rows, "cookies": crows, "dns": dns_rows, "findings": findings,
        "missing_configurations": [f["title"] for f in failing], "fixes": fixes,
        "not_checked": [{"id": f["id"], "title": f["title"], "reason": f["detail"]} for f in findings if f["status"] == "not_checked"] + [{"id": "note", "title": "Notes", "reason": l} for l in limits],
        "disclaimer": "Read-only checks of publicly visible configuration (1 HEAD + 1 homepage GET, DNS lookups). It is not a vulnerability scan or penetration test. 'Could not be checked' never means 'pass'.",
    }

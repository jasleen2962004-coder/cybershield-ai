"""
Website / URL structural analysis (offline, no network access).
---------------------------------------------------------------
Pure string analysis of the URL: scheme, shorteners, raw IPs, odd TLDs,
brand impersonation (typosquatting / homoglyphs / brand-in-subdomain), punycode
homographs, userinfo tricks, suspicious keywords. External reputation lookups,
redirect tracing and SSL checks live in services/url_intel.py and build on this.

The return shape of analyze_url() is backwards-compatible with v1
(url, domain, is_https, risk_score, risk_level, findings) with extra fields.
"""
import re
import ipaddress
from urllib.parse import urlparse

import tldextract

from services.scoring import level_from_score

# Offline-only public-suffix handling: no network call at import or run time.
_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

# brand -> registered domains that legitimately belong to it
BRANDS = {
    "paypal": ["paypal.com", "paypal.me"],
    "google": ["google.com", "google.co.in", "gmail.com", "youtube.com", "goo.gl", "googleusercontent.com"],
    "amazon": ["amazon.com", "amazon.in", "amazonaws.com", "amzn.to", "amazon.co.uk"],
    "sbi": ["sbi.co.in", "onlinesbi.sbi", "sbi.bank.in", "sbicard.com", "sbilife.co.in", "onlinesbi.com"],
    "hdfc": ["hdfcbank.com", "hdfc.com", "hdfclife.com", "hdfcbank.net"],
    "icici": ["icicibank.com", "icicidirect.com", "icicilombard.com", "iciciprulife.com"],
    "axisbank": ["axisbank.com"],
    "kotak": ["kotak.com", "kotakbank.com"],
    "paytm": ["paytm.com", "paytmbank.com", "paytm.in"],
    "phonepe": ["phonepe.com"],
    "microsoft": ["microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com", "windows.com"],
    "apple": ["apple.com", "icloud.com"],
    "facebook": ["facebook.com", "fb.com", "fb.me"],
    "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com", "whatsapp.net", "wa.me"],
    "netflix": ["netflix.com"],
    "flipkart": ["flipkart.com", "fkrt.it"],
    "irctc": ["irctc.co.in"],
    "linkedin": ["linkedin.com", "lnkd.in"],
    "twitter": ["twitter.com", "x.com", "t.co"],
}

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "shorturl.at",
    "ow.ly", "t.ly", "buff.ly", "rebrand.ly", "tiny.cc", "s.id", "lnkd.in", "wa.me",
}
# kept for backwards compatibility with v1 imports
SHORTENERS = sorted(SHORTENER_DOMAINS)
KNOWN_BRANDS = list(BRANDS)

SUSPICIOUS_TLDS = {"xyz", "top", "click", "loan", "work", "gq", "tk", "ml", "cf", "ga", "fit", "zip", "mov", "rest", "country", "icu", "cam", "monster"}
SUSPICIOUS_KEYWORDS = ["login", "signin", "verify", "verification", "secure", "update", "kyc", "account", "wallet",
                       "bonus", "reward", "claim", "refund", "gift", "prize", "support", "helpdesk", "suspend", "unlock"]

_HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a", "$": "s"})


def levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return levenshtein(b, a)
    if len(b) == 0:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        cur = [i + 1]
        for j, cb in enumerate(b):
            cur.append(min(prev[j + 1] + 1, cur[j] + 1, prev[j] + (ca != cb)))
        prev = cur
    return prev[-1]


def _normalize_homoglyphs(s: str) -> str:
    return s.translate(_HOMOGLYPHS).replace("rn", "m").replace("vv", "w")


def parse_url(raw: str) -> dict:
    """Parse without any network access. Returns parts or {'error': str}."""
    raw = (raw or "").strip()
    if not raw:
        return {"error": "Please enter a URL."}
    if len(raw) > 2048:
        return {"error": "That URL is too long (limit 2048 characters)."}
    if re.search(r"\s", raw):
        return {"error": "A URL cannot contain spaces. Check what you pasted."}
    m = re.match(r"^([a-zA-Z][a-zA-Z0-9+.\-]*):", raw)
    has_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://", raw))
    if m and not has_scheme and m.group(1).lower() in ("javascript", "data", "file", "vbscript", "mailto", "tel", "sms", "upi"):
        return {"error": f"'{m.group(1)}:' links are not web URLs and are not analysed here."}
    if has_scheme and not raw.lower().startswith(("http://", "https://")):
        return {"error": "Only http:// and https:// URLs can be analysed."}
    url = raw if has_scheme else "http://" + raw
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port
    except ValueError:
        return {"error": "That does not look like a valid URL."}
    if not host or not re.match(r"^[a-z0-9.\-_\[\]:]+$", host) and not host.startswith("xn--") and not _is_idna(host):
        return {"error": "That does not look like a valid web address."}
    ext = _extract(host)
    registered = ".".join(p for p in (ext.domain, ext.suffix) if p)
    is_ip = _is_ip(host)
    if not is_ip and not registered:
        return {"error": "That does not look like a valid domain name (no recognised domain extension)."}
    return {
        "input": raw,
        "url": url,
        "scheme_provided": has_scheme,
        "is_https": url.lower().startswith("https://") if has_scheme else False,
        "host": host,
        "port": port,
        "userinfo": ("@" in parsed.netloc),
        "path": parsed.path or "",
        "query": parsed.query or "",
        "registered_domain": host if is_ip else registered,
        "sld": ext.domain,
        "subdomain": ext.subdomain,
        "suffix": ext.suffix,
        "is_ip": is_ip,
    }


def _is_idna(host: str) -> bool:
    try:
        host.encode("idna")
        return True
    except UnicodeError:
        return False


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _f(key, label, severity, explanation, points):
    return {"key": key, "label": label, "severity": severity, "explanation": explanation, "points": points}


def analyze_parsed(p: dict) -> dict:
    findings = []
    host, reg, sld = p["host"], p["registered_domain"], p["sld"]
    is_short = reg in SHORTENER_DOMAINS

    if p["scheme_provided"] and not p["is_https"]:
        findings.append(_f("no_https", "No HTTPS encryption", "medium",
                           "The link uses plain http://, which is unusual for a legitimate login or payment page.", 20))

    if is_short:
        findings.append(_f("shortener", "URL shortening service", "medium",
                           "Shortened links hide the real destination, a technique often used to disguise phishing pages.", 25))

    if p["is_ip"]:
        findings.append(_f("ip_host", "Raw IP address instead of a domain", "high",
                           "Legitimate services almost never link directly to a bare IP address.", 30))

    if p["userinfo"]:
        findings.append(_f("userinfo_trick", "Credentials-style prefix in the address (user@host)", "high",
                           "Everything before the '@' is ignored by the browser. Attackers use it to make a link look like it belongs to a trusted site.", 30))

    if not p["is_ip"] and p["suffix"].split(".")[-1] in SUSPICIOUS_TLDS:
        findings.append(_f("suspicious_tld", "Uncommon domain extension", "low",
                           f"The extension “.{p['suffix']}” is frequently used for throwaway or low-cost scam sites.", 15))

    if "xn--" in host:
        try:
            decoded = host.encode("ascii").decode("idna")
        except UnicodeError:
            decoded = host
        findings.append(_f("punycode", "Internationalised (punycode) domain", "high",
                           f"The domain uses look-alike characters (it displays as “{decoded}”). Attackers use these to imitate trusted brands.", 25))

    if p["port"] and p["port"] not in (80, 443):
        findings.append(_f("odd_port", f"Non-standard port :{p['port']}", "medium",
                           "Legitimate public websites rarely use unusual ports.", 10))

    if len(p["subdomain"].split(".")) >= 3 and p["subdomain"]:
        findings.append(_f("many_subdomains", "Unusually many subdomains", "low",
                           "Long subdomain chains are a common way to push the real domain out of sight on small screens.", 10))

    if host.replace("xn--", "").count("-") >= 3:
        findings.append(_f("many_hyphens", "Unusually complex domain name", "low",
                           "Domains with many hyphens or extra words are often used to imitate a trusted brand name.", 10))

    if len(p["url"]) > 120:
        findings.append(_f("long_url", "Very long URL", "low", "Very long URLs are often used to hide the real destination.", 5))

    # ---- brand impersonation ----
    if not p["is_ip"] and not is_short:
        brand_hit = _brand_impersonation(p)
        if brand_hit:
            findings.append(brand_hit)

    kw_host = [k for k in SUSPICIOUS_KEYWORDS if k in host.replace("-", " ").replace(".", " ").split() or (k in sld and len(k) >= 5)]
    if kw_host and not is_short:
        findings.append(_f("suspicious_keywords", "Pressure/verification words in the domain", "low",
                           f"The domain contains words such as “{kw_host[0]}”, which scam sites use to look official.", 10))

    score = min(100, sum(f["points"] for f in findings))
    return {
        "url": p["input"],
        "normalized_url": p["url"],
        "domain": host,
        "host": host,
        "registered_domain": reg,
        "scheme_provided": p["scheme_provided"],
        "is_https": p["is_https"],
        "is_shortener": is_short,
        "risk_score": score,
        "risk_level": level_from_score(score),
        "findings": findings,
    }


def _brand_impersonation(p: dict):
    reg, host, sld = p["registered_domain"], p["host"], p["sld"]
    tokens = [t for t in re.split(r"[.\-_]", host) if t]
    sld_norm = _normalize_homoglyphs(sld)
    for brand, official in BRANDS.items():
        if reg in official or any(reg.endswith("." + o) for o in official):
            return None  # genuinely the brand's own domain
    for brand in BRANDS:
        official_txt = ", ".join(BRANDS[brand][:2])
        # 1. exact brand word used inside someone else's domain (paypal.com.evil.xyz, sbi-kyc-update.com)
        if brand in tokens or any(_normalize_homoglyphs(t) == brand for t in tokens if t != brand):
            where = "subdomain" if brand in p["subdomain"].split(".") else "domain name"
            return _f("brand_impersonation", f"Uses the “{brand}” name but is not {brand}'s site", "high",
                      f"The {where} contains “{brand}” (or a look-alike), yet the real domain is “{reg}”. {brand.title()}'s genuine domains are e.g. {official_txt}.", 35)
        # 2. typosquat of the main label
        for cand in {sld, sld_norm}:
            if len(cand) >= 4 and cand != brand:
                dist = levenshtein(cand, brand)
                if (dist == 1 and len(brand) >= 4) or (dist == 2 and len(brand) >= 6):
                    return _f("typosquatting", f"Looks similar to “{brand}”", "high",
                              f"The domain “{reg}” closely resembles “{brand}” but is not the same site — a common typosquatting trick. Genuine domains: {official_txt}.", 35)
    path_l = (p["path"] + "?" + p["query"]).lower()
    for brand in BRANDS:
        if re.search(r"(?<![a-z])" + re.escape(brand) + r"(?![a-z])", path_l):
            return _f("brand_in_path", f"“{brand}” appears in the link path of an unrelated domain", "medium",
                      f"The page lives on “{reg}”, not on {brand.title()}'s own domains, even though the path mentions {brand}.", 15)
    return None


def analyze_url(url: str) -> dict:
    """v1-compatible entry point (pure string analysis)."""
    p = parse_url(url)
    if "error" in p:
        raise ValueError(p["error"])
    return analyze_parsed(p)

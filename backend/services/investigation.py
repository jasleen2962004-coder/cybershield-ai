"""
Multi-evidence Scam Investigation
----------------------------------
Takes messages, screenshots, URLs, phone numbers, e-mails, UPI IDs and social
handles; analyses each; extracts entities; links evidence that shares entities;
detects repeated-indicator patterns; builds a graph; and scores the case.

IMPORTANT WORDING RULE: items that mention the same identifier are "linked by a
shared indicator". That is NOT evidence of a common author or criminal network.
Every relationship carries that caveat, and the report repeats it.
"""
import re
from collections import Counter, defaultdict

from services import qr_service
from services.entities import extract_entities, normalize_phone
from services.message_analysis import analyze_message_full
from services.ocr_service import extract_text_from_image
from services.payment_service import analyze_upi
from services.scoring import clamp, level_from_score, max_level
from services.url_intel import analyze_url_full
from services.url_service import analyze_parsed, parse_url

MAX_ITEMS, MAX_AI_ITEMS = 15, 5
FREE_MAIL = {"gmail.com", "yahoo.com", "yahoo.co.in", "outlook.com", "hotmail.com", "live.com", "rediffmail.com", "icloud.com",
             "proton.me", "protonmail.com", "aol.com", "zoho.com", "mail.com"}
CAVEAT = ("Linked only because both items mention the same indicator. This does not show that the same person or group "
          "is behind them - innocent explanations (e.g. a forwarded message) are possible.")
TYPE_LABEL = {"message": "Message", "screenshot": "Screenshot", "url": "URL", "phone": "Phone number", "email": "E-mail",
              "upi": "UPI ID", "social": "Social profile"}


# ---------------------------------------------------------------- per-item analysis
def _item(summary, score, findings, entities=None, **extra):
    score = int(round(clamp(score)))
    return {"risk_score": score, "risk_level": level_from_score(score), "summary": summary, "findings": findings,
            "entities": entities or {}, **extra}


def _from_result(r: dict):
    findings = [{"label": i["label"], "explanation": i["explanation"]} for i in r.get("risk_indicators", [])]
    return _item(r["explanation"], r["risk_score"], findings, r.get("extracted_entities"),
                 scam_type=r.get("scam_type"), tactics=[t["label"] for t in r.get("detected_tactics", [])],
                 highlights=r.get("highlights"), ai_analysis=r.get("ai_analysis"), threat_intel=r.get("threat_intel"),
                 url_report=r.get("url_report"), ml_prediction=r.get("ml_prediction"), is_scam=r.get("is_scam"),
                 confirmed_threat=bool([c for u in r.get("url_checks", []) for c in u.get("threats", [])] or
                                       (r.get("url_report") or {}).get("threats")))


def analyze_phone(value: str):
    n = normalize_phone(value)
    digits = n[1:]
    valid_in = n.startswith("+91") and len(digits) == 12 and digits[2] in "6789"
    findings = [{"label": "Indian mobile number format" if valid_in else "International / non-standard number format",
                 "explanation": "Format check only." if valid_in else "Could not be matched to a standard Indian mobile format; verify the country code."},
                {"label": "No public reputation source", "explanation": "There is no public registry that can confirm whether a phone number is fraudulent. Its relevance comes from how it is used in your evidence."}]
    return _item("A phone number's risk depends on context (what it is used for), so its own score is low. See linked evidence.", 5,
                 findings, {"phone_numbers": [n]})


def analyze_email(value: str):
    value = value.strip().lower()
    if not re.fullmatch(r"[a-z0-9._%+\-]+@[a-z0-9\-]+(\.[a-z0-9\-]+)*\.[a-z]{2,}", value):
        return _item("This does not look like a valid e-mail address.", 15,
                     [{"label": "Malformed address", "explanation": "Check how it was copied."}], {})
    domain = value.split("@")[1]
    findings, score = [], 5
    if domain in FREE_MAIL:
        findings.append({"label": "Free webmail provider", "explanation": "Official organisations normally write from their own domain, not free webmail."})
        score += 15
    else:
        p = parse_url(domain)
        if "error" not in p:
            for f in analyze_parsed(p)["findings"]:
                findings.append({"label": f["label"], "explanation": f["explanation"]})
                score += f["points"]
    return _item("E-mail address reviewed for provider type and look-alike domain tricks only.", score, findings, {"emails": [value]})


def analyze_social(value: str):
    value = value.strip()
    if re.match(r"^(https?://|www\.)", value, re.I):
        return None  # treat as URL
    return _item("A social-media handle cannot be verified from the handle alone.", 10,
                 [{"label": "Unverifiable", "explanation": "Check account age, followers and whether it is verified on the platform itself."}], {})


def _analyze_screenshot(name: str, data: bytes, use_ai: bool, active: bool):
    ocr = extract_text_from_image(data)
    text = ocr["text"]
    qr = qr_service.decode_qr(data)
    qr_items = []
    if qr["status"] == "ok":
        qr_items = [qr_service.analyze_payload(c, active=False) for c in qr["codes"][:3]]
    if text:
        res = analyze_message_full(text, include_ai=use_ai)
        item = _from_result(res)
        item["extracted_text"] = text
    else:
        item = _item(ocr.get("note") or "No readable text was found in this image.", 0, [], {}, extracted_text="")
    if qr_items:
        worst = max(qr_items, key=lambda q: q["risk_score"])
        item["qr_codes"] = [{"raw": q["raw"], "kind": q["kind"], "risk_score": q["risk_score"], "summary": q["summary"]} for q in qr_items]
        item["findings"] += [{"label": f"QR code inside image ({q['label']})", "explanation": q["summary"]} for q in qr_items]
        item["risk_score"] = max(item["risk_score"], worst["risk_score"])
        item["risk_level"] = level_from_score(item["risk_score"])
        ents = extract_entities(" ".join(q["raw"] for q in qr_items))
        for k, v in ents.items():
            item["entities"][k] = list(dict.fromkeys(item["entities"].get(k, []) + v))
    return item


# ---------------------------------------------------------------- graph building
def _norm_url(u: str) -> str:
    p = parse_url(u)
    if "error" in p:
        return u.lower().strip("/")
    return (p["host"] + (p["path"].rstrip("/") if p["path"] != "/" else "") + (("?" + p["query"]) if p["query"] else "")).lower()


def run_investigation(items: list, images: list, active: bool = False, use_ai: bool = True) -> dict:
    evidence = []
    ai_budget = MAX_AI_ITEMS
    seq = 0
    for it in items[:MAX_ITEMS]:
        typ, value = it.get("type"), (it.get("value") or "").strip()
        if not value or typ not in TYPE_LABEL:
            continue
        seq += 1
        eid = f"E{seq}"
        try:
            if typ == "message":
                res = _from_result(analyze_message_full(value, include_ai=use_ai and ai_budget > 0))
                ai_budget -= 1
            elif typ in ("url", "social") and (typ == "url" or analyze_social(value) is None):
                res = _from_result(analyze_url_full(value, active=active))
            elif typ == "phone":
                res = analyze_phone(value)
            elif typ == "email":
                res = analyze_email(value)
            elif typ == "upi":
                u = analyze_upi(value)
                res = _item("UPI ID reviewed for format, provider handle and wording. No public reputation database exists for UPI IDs.", u["score"],
                            [{"label": f["label"], "explanation": f["explanation"]} for f in u["findings"]], {"upi_ids": [u["vpa"].lower()]})
            else:
                res = analyze_social(value)
        except ValueError as exc:
            res = _item(f"Could not analyse this item: {exc}", 0, [{"label": "Invalid input", "explanation": str(exc)}], {})
        evidence.append({"id": eid, "type": typ, "label": f"{TYPE_LABEL[typ]} {eid}", "value": value[:2000], "analysis": res})
    for name, data in images[:6]:
        seq += 1
        eid = f"E{seq}"
        res = _analyze_screenshot(name, data, use_ai and ai_budget > 0, active)
        ai_budget -= 1
        evidence.append({"id": eid, "type": "screenshot", "label": f"Screenshot {eid}", "value": name, "analysis": res})

    # make sure each typed value is also an entity of its own evidence item
    for ev in evidence:
        ent, a = ev["analysis"]["entities"], ev["analysis"]
        key = {"phone": "phone_numbers", "email": "emails", "upi": "upi_ids", "url": "urls"}.get(ev["type"])
        if key and ev["type"] != "upi" and not ent.get(key):
            ent[key] = [normalize_phone(ev["value"]) if ev["type"] == "phone" else ev["value"].lower() if ev["type"] == "email" else ev["value"]]
        if ev["type"] == "upi" and not ent.get("upi_ids"):
            ent["upi_ids"] = [ev["value"].lower()]

    graph = _build_graph(evidence)
    patterns = _detect_patterns(evidence, graph)
    overall = _overall(evidence, patterns)
    return _assemble(evidence, graph, patterns, overall, active)


def _build_graph(evidence: list) -> dict:
    nodes, edges = {}, []
    ent_to_ev = defaultdict(set)

    def add_entity(etype, value, display=None):
        nid = f"{etype}:{value}"
        nodes.setdefault(nid, {"id": nid, "kind": "entity", "type": etype, "label": display or value, "value": value, "evidence_ids": []})
        return nid

    for ev in evidence:
        a = ev["analysis"]
        nodes[ev["id"]] = {"id": ev["id"], "kind": "evidence", "type": ev["type"], "label": ev["label"], "risk_score": a["risk_score"],
                           "risk_level": a["risk_level"], "preview": ev["value"][:80]}
        ent = a["entities"]
        found = []
        for u in ent.get("urls", []):
            nid = add_entity("url", _norm_url(u), u[:60])
            found.append(nid)
            p = parse_url(u)
            if "error" not in p and not p["is_ip"]:
                dn = add_entity("domain", p["registered_domain"])
                edges.append({"id": f"{nid}>{dn}", "source": nid, "target": dn, "type": "belongs_to", "label": "on domain", "strength": "structural"})
        for v in ent.get("phone_numbers", []):
            found.append(add_entity("phone", v))
        for v in ent.get("upi_ids", []):
            found.append(add_entity("upi", v))
        for v in ent.get("bank_accounts", []):
            found.append(add_entity("bank_account", v))
        for v in ent.get("emails", []):
            nid = add_entity("email", v)
            found.append(nid)
            dom = v.split("@")[1]
            if dom not in FREE_MAIL:
                dn = add_entity("domain", dom)
                edges.append({"id": f"{nid}>{dn}", "source": nid, "target": dn, "type": "belongs_to", "label": "on domain", "strength": "structural"})
        for nid in dict.fromkeys(found):
            ent_to_ev[nid].add(ev["id"])
            edges.append({"id": f"{ev['id']}>{nid}", "source": ev["id"], "target": nid, "type": "contains", "label": "mentions", "strength": "direct"})
    # domains inherit evidence membership through their URL/e-mail entities
    for e in edges:
        if e["type"] == "belongs_to":
            ent_to_ev[e["target"]] |= ent_to_ev[e["source"]]
    for nid, evs in ent_to_ev.items():
        nodes[nid]["evidence_ids"] = sorted(evs)
        nodes[nid]["shared"] = len(evs) >= 2
    sims = _text_similarity(evidence)
    for (a, b, s) in sims:
        edges.append({"id": f"{a}~{b}", "source": a, "target": b, "type": "similar_wording", "label": f"similar wording {int(s * 100)}%",
                      "strength": "weak", "score": round(s, 2), "caveat": "Wording similarity can be a template shared by unrelated scams, or by a legitimate notice."})
    return {"nodes": list(nodes.values()), "edges": edges, "similarities": sims}


def _text_similarity(evidence: list, threshold: float = 0.55):
    texts = [(e["id"], e["analysis"].get("extracted_text") or (e["value"] if e["type"] == "message" else "")) for e in evidence]
    texts = [(i, t) for i, t in texts if t and len(t.split()) >= 5]
    if len(texts) < 2:
        return []
    try:
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.metrics.pairwise import cosine_similarity
        vec = TfidfVectorizer(ngram_range=(1, 2), stop_words="english", sublinear_tf=True)
        X = vec.fit_transform([t.lower() for _, t in texts])
        S = cosine_similarity(X)
    except ValueError:
        return []
    out = []
    for i in range(len(texts)):
        for j in range(i + 1, len(texts)):
            if S[i][j] >= threshold:
                out.append((texts[i][0], texts[j][0], float(S[i][j])))
    return out


def _detect_patterns(evidence: list, graph: dict) -> list:
    pats = []
    by_id = {e["id"]: e for e in evidence}
    sev = {"upi": "high", "bank_account": "high", "phone": "medium", "email": "medium", "url": "medium", "domain": "medium"}
    names = {"upi": "UPI ID", "bank_account": "bank account number", "phone": "phone number", "email": "e-mail address", "url": "URL", "domain": "domain"}
    for n in graph["nodes"]:
        if n["kind"] != "entity" or len(n["evidence_ids"]) < 2:
            continue
        t = n["type"]
        key = "shared_domain" if t == "domain" else f"repeated_{t}"
        title = (f"Domain “{n['value']}” appears in {len(n['evidence_ids'])} pieces of evidence" if t == "domain"
                 else f"Same {names[t]} appears in {len(n['evidence_ids'])} pieces of evidence")
        pats.append({"key": key, "label": title, "severity": sev.get(t, "medium"), "evidence_ids": n["evidence_ids"], "entity": n["id"],
                     "explanation": f"{n['label']} is mentioned in {', '.join(n['evidence_ids'])}. " + CAVEAT})
    for a, b, s in graph["similarities"]:
        pats.append({"key": "similar_wording", "label": f"{a} and {b} use very similar wording ({int(s * 100)}%)", "severity": "low",
                     "evidence_ids": [a, b], "entity": None,
                     "explanation": "Scam messages are often sent from templates, but similar wording alone is weak evidence of a shared source."})
    cats = defaultdict(list)
    for e in evidence:
        a = e["analysis"]
        if a.get("is_scam") and a.get("scam_type"):
            cats[a["scam_type"]].append(e["id"])
    for cat, ids in cats.items():
        if len(ids) >= 2:
            pats.append({"key": "consistent_scam_category", "label": f"{len(ids)} items classified as “{cat}”", "severity": "medium",
                         "evidence_ids": ids, "entity": None,
                         "explanation": "Several items independently match the same scam type (model prediction, not confirmed)."})
    for e in evidence:
        a = e["analysis"]
        tact = a.get("tactics") or []
        if "Payment pressure" in tact and a["entities"].get("upi_ids"):
            pats.append({"key": "payment_request", "label": f"{e['id']} pressures you to pay to a UPI ID", "severity": "high",
                         "evidence_ids": [e["id"]], "entity": None,
                         "explanation": "A message combining payment pressure with a UPI ID is a classic payment-scam shape."})
        if a.get("confirmed_threat"):
            pats.append({"key": "threat_intel_confirmed", "label": f"{e['id']} contains a link listed by threat intelligence", "severity": "critical",
                         "evidence_ids": [e["id"]], "entity": None,
                         "explanation": "An external threat-intelligence source lists a URL in this item as malicious."})
        for f in a.get("findings", []):
            if f["label"].startswith(("Uses the “", "Looks similar to")):
                pats.append({"key": "brand_impersonation", "label": f"{e['id']}: {f['label']}", "severity": "high",
                             "evidence_ids": [e["id"]], "entity": None, "explanation": f["explanation"]})
                break
    return pats


def _overall(evidence: list, patterns: list) -> dict:
    scores = [e["analysis"]["risk_score"] for e in evidence]
    base = max(scores) if scores else 0
    bonus_map = {"critical": 0, "high": 8, "medium": 4, "low": 1}
    bonus = min(15, sum(bonus_map[p["severity"]] for p in patterns if p["key"] != "threat_intel_confirmed"))
    score = base + bonus
    confirmed = any(p["key"] == "threat_intel_confirmed" for p in patterns)
    if confirmed:
        score = max(score, 90)
    score = int(round(clamp(score)))
    return {"risk_score": score, "risk_level": level_from_score(score), "base": base, "corroboration_bonus": bonus,
            "confirmed_threat_intel": confirmed,
            "method": "Overall = highest individual score + corroboration bonus (max +15) for repeated indicators and consistent patterns; "
                      "a confirmed threat-intelligence listing sets a floor of 90."}


def _assemble(evidence, graph, patterns, overall, active):
    agg = defaultdict(list)
    for e in evidence:
        for k, v in e["analysis"]["entities"].items():
            if isinstance(v, list):
                agg[k] += [x for x in v if x not in agg[k]]
    cat_counts = Counter(e["analysis"].get("scam_type") for e in evidence if e["analysis"].get("is_scam") and e["analysis"].get("scam_type"))
    scam_type = cat_counts.most_common(1)[0][0] if cat_counts else ("No scam pattern detected" if overall["risk_score"] <= 30 else "Suspicious multi-evidence case")
    actions = []
    if overall["risk_level"] in ("high", "critical"):
        actions += ["Do not click links, call numbers or send money based on any of this evidence.",
                    "Keep the original messages and screenshots - do not delete them. They are useful for a police or bank report."]
    if any(p["key"] in ("repeated_upi", "repeated_bank_account", "payment_request") for p in patterns):
        actions.append("If you have already paid: contact your bank immediately, ask them to flag the transaction, and call the national cybercrime helpline 1930 / file at cybercrime.gov.in.")
    if any(e["type"] in ("message", "screenshot") for e in evidence):
        actions.append("Block and report the sender on the platform they used (WhatsApp, SMS, e-mail provider).")
    actions += ["Never share OTPs, UPI PIN, passwords or card details with anyone who contacted you first.",
                "Verify any organisation by contacting it through its official website or app, not through contact details in these messages."]
    return {
        "risk_score": overall["risk_score"], "risk_level": overall["risk_level"], "is_scam": overall["risk_score"] > 50,
        "scam_type": scam_type, "confidence": overall["risk_score"],
        "explanation": (f"{len(evidence)} piece(s) of evidence analysed. "
                        + (f"{len(patterns)} pattern(s) found across them. " if patterns else "No shared indicators were found between items. ")
                        + "Linked items share an indicator only - this does not prove a common author or criminal network."),
        "detected_tactics": [], "similar_examples": [],
        "risk_indicators": [{"key": f"p{i}", "label": p["label"], "explanation": p["explanation"]} for i, p in enumerate(patterns)],
        "recommended_action": actions,
        "input_type": "investigation",
        "extracted_entities": dict(agg),
        "investigation": {
            "evidence": evidence,
            "graph": {"nodes": graph["nodes"], "edges": graph["edges"]},
            "patterns": patterns,
            "overall": overall,
            "relationship_caveat": CAVEAT,
            "active_probing": active,
        },
        "evidence": [{"id": e["id"], "type": e["type"], "label": e["label"], "value": e["value"][:300],
                      "risk_score": e["analysis"]["risk_score"], "risk_level": e["analysis"]["risk_level"]} for e in evidence],
        "limitations": [
            "Relationships show shared indicators only; they are not proof of a common offender or network.",
            "Individual scores for phone numbers, e-mails and UPI IDs reflect format and wording checks only - no public fraud registry exists for them.",
            "AI-generated observations are unverified; ML predictions come from a small sample-trained model.",
            "Links were never opened unless 'contact the site' was selected, and then only headers were read.",
        ],
    }

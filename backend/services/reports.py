"""
Security Report Generation (PDF, ReportLab)
--------------------------------------------
Builds a branded report from the REAL stored analysis result - nothing in the
PDF is placeholder text. Seven sections:

 1 Report Overview   2 Submitted Evidence   3 Detection Results   4 Risk Assessment
 5 Suspicious Indicators   6 Security Recommendations   7 Analysis Limitations

All URLs are "defanged" (hxxp / [.]) so nobody can click a malicious link by accident.
"""
import datetime
import io
import logging
import os
import re
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas
from reportlab.platypus import (KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle)

from database import db
from services.entities import URL_RE

log = logging.getLogger(__name__)
BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPORT_DIR = os.environ.get("CYBERSHIELD_REPORT_DIR") or os.path.join(BASE, "data", "reports")

NAVY, ELECTRIC, TEAL = colors.HexColor("#0b1120"), colors.HexColor("#2563eb"), colors.HexColor("#14b8b8")
INK, MUTED, LINE = colors.HexColor("#111827"), colors.HexColor("#6b7280"), colors.HexColor("#d1d5db")
LEVEL_COLORS = {"low": "#16a34a", "medium": "#d97706", "high": "#dc2626", "critical": "#7f1d1d"}
TYPE_TITLES = {"message": "Message Analysis Report", "screenshot": "Screenshot Analysis Report", "url": "URL / Website Analysis Report",
               "qr": "QR Code Analysis Report", "payment": "Payment Safety Report", "investigation": "Scam Investigation Report"}

_font_ok = False
_cmap = set()


def _init_fonts():
    global _font_ok, _cmap
    if _font_ok:
        return
    fdir = os.path.join(BASE, "assets", "fonts")
    try:
        reg = TTFont("DejaVu", os.path.join(fdir, "DejaVuSans.ttf"))
        pdfmetrics.registerFont(reg)
        pdfmetrics.registerFont(TTFont("DejaVu-Bold", os.path.join(fdir, "DejaVuSans-Bold.ttf")))
        pdfmetrics.registerFontFamily("DejaVu", normal="DejaVu", bold="DejaVu-Bold", italic="DejaVu", boldItalic="DejaVu-Bold")
        _cmap = set(reg.face.charToGlyph.keys())
        _font_ok = True
    except Exception as exc:  # fall back to built-in Helvetica
        log.warning("Could not load DejaVu fonts (%s); using Helvetica.", exc)
        _font_ok = True


def _fonts():
    return ("DejaVu", "DejaVu-Bold") if _cmap else ("Helvetica", "Helvetica-Bold")


def defang(text: str) -> str:
    def _d(m):
        u = m.group(0).replace("https://", "hxxps://").replace("http://", "hxxp://")
        return re.sub(r"\.(?=[A-Za-z0-9])", "[.]", u)
    return URL_RE.sub(_d, text)


def S(value, limit=None, do_defang=True) -> str:
    """Make arbitrary text safe for a ReportLab Paragraph."""
    s = "" if value is None else str(value)
    if limit and len(s) > limit:
        s = s[:limit] + " …"
    if do_defang:
        s = defang(s)
    if _cmap:
        s = "".join(c if (ord(c) in _cmap or c in "\n\t") else "?" for c in s)
    return escape(s).replace("\n", "<br/>")


def report_id_for(analysis_id: int, created_at: str) -> str:
    day = (created_at or "")[:10].replace("-", "") or datetime.datetime.utcnow().strftime("%Y%m%d")
    return f"CSA-{day}-{analysis_id:06d}"


# ---------------------------------------------------------------------------- page furniture
class _Numbered(canvas.Canvas):
    meta = {}

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._saved = []

    def showPage(self):
        self._saved.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._saved)
        for state in self._saved:
            self.__dict__.update(state)
            self._furniture(total)
            super().showPage()
        super().save()

    def _furniture(self, total):
        reg, bold = _fonts()
        w, h = A4
        self.setFillColor(NAVY)
        self.rect(0, h - 22 * mm, w, 22 * mm, stroke=0, fill=1)
        # shield glyph
        self.setFillColor(ELECTRIC)
        p = self.beginPath()
        x, y = 15 * mm, h - 17 * mm
        p.moveTo(x, y + 9 * mm); p.lineTo(x + 5.5 * mm, y + 9 * mm - 1.5 * mm); p.lineTo(x + 11 * mm, y + 9 * mm)
        p.lineTo(x + 11 * mm, y + 4 * mm); p.curveTo(x + 11 * mm, y + 1 * mm, x + 5.5 * mm, y - 1 * mm, x + 5.5 * mm, y - 1 * mm)
        p.curveTo(x + 5.5 * mm, y - 1 * mm, x, y + 1 * mm, x, y + 4 * mm); p.close()
        self.drawPath(p, stroke=0, fill=1)
        self.setStrokeColor(colors.white); self.setLineWidth(1.4)
        self.line(x + 3 * mm, y + 4 * mm, x + 5 * mm, y + 2.4 * mm); self.line(x + 5 * mm, y + 2.4 * mm, x + 8.4 * mm, y + 6 * mm)
        self.setFillColor(colors.white); self.setFont(bold, 15)
        self.drawString(30 * mm, h - 13.5 * mm, "CyberShield")
        self.setFillColor(colors.HexColor("#5b9dff")); self.drawString(30 * mm + pdfmetrics.stringWidth("CyberShield ", bold, 15), h - 13.5 * mm, "AI")
        self.setFont(reg, 8); self.setFillColor(colors.HexColor("#9ca3af"))
        self.drawRightString(w - 15 * mm, h - 12 * mm, "Security Analysis Report")
        self.drawRightString(w - 15 * mm, h - 16.5 * mm, self.meta.get("report_id", ""))
        self.setStrokeColor(LINE); self.setLineWidth(0.5)
        self.line(15 * mm, 14 * mm, w - 15 * mm, 14 * mm)
        self.setFillColor(MUTED); self.setFont(reg, 7.5)
        self.drawString(15 * mm, 9.5 * mm, "Generated by CyberShield AI. Indicators and predictions are guidance, not legal or forensic proof.")
        self.drawRightString(w - 15 * mm, 9.5 * mm, f"Page {self._pageNumber} of {total}")


def _styles():
    reg, bold = _fonts()
    return {
        "title": ParagraphStyle("title", fontName=bold, fontSize=20, leading=24, textColor=INK, spaceAfter=2),
        "sub": ParagraphStyle("sub", fontName=reg, fontSize=9.5, leading=13, textColor=MUTED, spaceAfter=8),
        "h1": ParagraphStyle("h1", fontName=bold, fontSize=13, leading=16, textColor=ELECTRIC, spaceBefore=12, spaceAfter=5),
        "h2": ParagraphStyle("h2", fontName=bold, fontSize=10, leading=13, textColor=INK, spaceBefore=7, spaceAfter=3),
        "body": ParagraphStyle("body", fontName=reg, fontSize=9, leading=12.5, textColor=INK, alignment=TA_LEFT),
        "small": ParagraphStyle("small", fontName=reg, fontSize=8, leading=10.5, textColor=MUTED),
        "cell": ParagraphStyle("cell", fontName=reg, fontSize=8.5, leading=11, textColor=INK),
        "cellb": ParagraphStyle("cellb", fontName=bold, fontSize=8.5, leading=11, textColor=INK),
        "quote": ParagraphStyle("quote", fontName=reg, fontSize=8.5, leading=11.5, textColor=INK, backColor=colors.HexColor("#f3f4f6"),
                                borderPadding=(5, 6, 5, 6), leftIndent=4, rightIndent=4, spaceBefore=3, spaceAfter=6),
        "bullet": ParagraphStyle("bullet", fontName=reg, fontSize=9, leading=12.5, leftIndent=12, bulletIndent=2, textColor=INK, spaceAfter=2),
    }


def _table(rows, widths, st, header=True, zebra=True):
    data = [[c if not isinstance(c, str) else Paragraph(c, st["cellb"] if (header and i == 0) else st["cell"]) for c in row] for i, row in enumerate(rows)]
    t = Table(data, colWidths=widths, repeatRows=1 if header else 0)
    style = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("GRID", (0, 0), (-1, -1), 0.4, LINE),
             ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
             ("TOPPADDING", (0, 0), (-1, -1), 3.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5)]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8effc"))]
    if zebra:
        style += [("ROWBACKGROUNDS", (0, 1 if header else 0), (-1, -1), [colors.white, colors.HexColor("#f9fafb")])]
    t.setStyle(TableStyle(style))
    return t


def _chip(level, score, st):
    c = LEVEL_COLORS.get(level, "#6b7280")
    return Paragraph(f'<font color="{c}"><b>{S(level.upper())} RISK</b></font> &nbsp; <b>{score}/100</b>', st["body"])


# ------------------------------------------------------------------------------- builder
def build_report_pdf(analysis_id: int, created_at: str, input_type: str, result: dict, report_id: str) -> bytes:
    _init_fonts()
    st = _styles()
    W = A4[0] - 30 * mm
    buf = io.BytesIO()
    _Numbered.meta = {"report_id": report_id}
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=30 * mm, bottomMargin=20 * mm,
                            title=f"CyberShield AI {report_id}", author="CyberShield AI")
    f = []
    level, score = result.get("risk_level", "low"), result.get("risk_score", 0)

    f += [Paragraph(S(TYPE_TITLES.get(input_type, "Security Analysis Report")), st["title"]),
          Paragraph(f"Report {S(report_id)} &nbsp;·&nbsp; generated {S(_fmt_dt(created_at))}", st["sub"])]

    # 1 ---------------------------------------------------------------- overview
    f.append(Paragraph("1. Report Overview", st["h1"]))
    rows = [["Report ID", S(report_id)], ["Analysis ID", S(analysis_id)], ["Analysis date (UTC)", S(_fmt_dt(created_at))],
            ["Analysis type", S(TYPE_TITLES.get(input_type, input_type).replace(" Report", ""))],
            ["Overall result", _chip(level, score, st)], ["Classification", S(result.get("scam_type", "-"))]]
    f.append(_table(rows, [38 * mm, W - 38 * mm], st, header=False))
    f += [Spacer(1, 4), Paragraph("<b>Summary.</b> " + S(result.get("explanation", "")), st["body"])]

    # 2 ---------------------------------------------------------------- evidence
    f.append(Paragraph("2. Submitted Evidence", st["h1"]))
    f.append(Paragraph("Links, domains and e-mail-style text are shown <i>defanged</i> (hxxp, [.]) so they cannot be opened accidentally.", st["small"]))
    f += _evidence_section(input_type, result, st, W)

    # 3 ---------------------------------------------------------------- detection
    f.append(Paragraph("3. Detection Results", st["h1"]))
    f += _detection_section(input_type, result, st, W)

    # 4 ---------------------------------------------------------------- risk assessment
    f.append(Paragraph("4. Risk Assessment", st["h1"]))
    f += _risk_section(input_type, result, st, W)

    # 5 ---------------------------------------------------------------- indicators
    f.append(Paragraph("5. Suspicious Indicators", st["h1"]))
    f += _indicator_section(result, st, W)

    # 6 ---------------------------------------------------------------- recommendations
    f.append(Paragraph("6. Security Recommendations", st["h1"]))
    recs = result.get("recommended_action") or ["No specific actions generated."]
    for i, r in enumerate(recs, 1):
        f.append(Paragraph(S(r), st["bullet"], bulletText=f"{i}."))
    ai = result.get("ai_analysis") or {}
    if ai.get("status") == "ok" and ai.get("recommendations"):
        f.append(Paragraph("Additional suggestions from the AI assessment (unverified):", st["h2"]))
        for r in ai["recommendations"]:
            f.append(Paragraph(S(r), st["bullet"], bulletText="•"))

    # 7 ---------------------------------------------------------------- limitations
    f.append(Paragraph("7. Analysis Limitations", st["h1"]))
    lims = list(result.get("limitations") or [])
    lims += ["This report reflects the information available at the time of analysis and may change as new threats are reported.",
             "A low risk score does not guarantee safety, and a high score is not proof of wrongdoing. Verify through official channels.",
             "CyberShield AI is a decision-support tool, not a legal, forensic or law-enforcement determination."]
    for l in dict.fromkeys(lims):
        f.append(Paragraph(S(l), st["bullet"], bulletText="•"))

    doc.build(f, canvasmaker=_Numbered)
    return buf.getvalue()


def _fmt_dt(iso: str) -> str:
    try:
        return datetime.datetime.fromisoformat((iso or "").replace("Z", "")).strftime("%d %b %Y, %H:%M UTC")
    except ValueError:
        return iso or "-"


def _kv_entities(ent: dict, st, W):
    labels = {"urls": "URLs", "phone_numbers": "Phone numbers", "emails": "E-mail addresses", "upi_ids": "UPI IDs",
              "bank_accounts": "Bank account numbers", "ifsc_codes": "IFSC codes", "amounts": "Amounts mentioned"}
    rows = [[S(labels[k]), S(", ".join(map(str, v)))] for k, v in (ent or {}).items() if k in labels and v]
    if not rows:
        return [Paragraph("No phone numbers, links, e-mail addresses or payment identifiers were extracted.", st["small"])]
    return [Paragraph("Extracted information", st["h2"]), _table([["Type", "Values"]] + rows, [38 * mm, W - 38 * mm], st)]


def _evidence_section(t, r, st, W):
    out = []
    if t == "message":
        out += [Paragraph("Message text", st["h2"]), Paragraph(S(r.get("_input_text") or r.get("input_text") or r.get("extracted_text") or "(text not stored)", 4000), st["quote"])]
    elif t == "screenshot":
        out += [Paragraph("Text extracted from the screenshot (OCR)", st["h2"]),
                Paragraph(S(r.get("extracted_text") or "(no text could be extracted)", 4000), st["quote"])]
    elif t == "url":
        u = (r.get("url_report") or {}).get("target", {})
        out += [Paragraph("Submitted URL", st["h2"]), Paragraph(S(u.get("input") or (r.get("extracted_entities") or {}).get("urls", [""])[0]), st["quote"])]
    elif t == "qr":
        out += [Paragraph("Decoded QR content", st["h2"]), Paragraph(S(r.get("extracted_text") or ""), st["quote"])]
        qr = r.get("qr") or {}
        if qr.get("codes"):
            c = qr["codes"][qr.get("primary_index", 0)]
            rows = [["Content type", S(c["label"])]] + [[S(k.replace("_", " ").title()), S(v)] for k, v in (c.get("fields") or {}).items() if v]
            out.append(_table(rows, [38 * mm, W - 38 * mm], st, header=False))
    elif t == "payment":
        out += [Paragraph("Submitted payment details", st["h2"]),
                Paragraph(S((r.get("evidence_summary") or "") or ", ".join((r.get("extracted_entities") or {}).get("upi_ids", []))), st["quote"])]
    elif t == "investigation":
        ev = r.get("evidence", [])
        rows = [["ID", "Type", "Submitted content", "Score"]] + [[S(e["id"]), S(e["type"]), S(e["value"], 140), S(f"{e['risk_score']} ({e['risk_level']})")] for e in ev]
        out += [_table(rows, [12 * mm, 22 * mm, W - 12 * mm - 22 * mm - 28 * mm, 28 * mm], st)]
    if t != "investigation":
        out += _kv_entities(r.get("extracted_entities"), st, W)
    else:
        out += _kv_entities(r.get("extracted_entities"), st, W)
    return out


def _detection_section(t, r, st, W):
    out = []
    ml = r.get("ml_prediction")
    rows = [["Source", "Kind of evidence", "Result"]]
    if ml:
        rows.append([S("ML classifier + rule engine"), S("Model prediction"),
                     S(f"Scam probability {ml.get('ml_probability')}% ; category: {ml.get('ml_category') or '-'} ; {ml.get('rule_signals')} rule signal(s). Method: {ml.get('method')}")])
    ai = r.get("ai_analysis")
    if ai:
        if ai.get("status") == "ok":
            rows.append([S(f"Gemini ({ai.get('model')})"), S("AI assessment - unverified"),
                         S(f"Scam likelihood {ai.get('scam_likelihood')}% (confidence {ai.get('confidence')}). {ai.get('summary', '')}")])
        else:
            rows.append([S("Gemini"), S("AI assessment"), S("Not performed: " + (ai.get("message") or ai.get("status", "")))])
    for ti in r.get("threat_intel") or []:
        label = ti.get("name", ti.get("source"))
        kind = "Confirmed listing" if ti.get("verdict") == "malicious" else "External lookup"
        res = (ti.get("status") if ti.get("status") != "ok" else (ti.get("verdict") or "ok").replace("_", " ")) + ". " + (ti.get("detail") or "")
        rows.append([S(label + (f" ({ti['url']})" if ti.get("url") else "")), S(kind), S(res, 300)])
    if len(rows) > 1:
        out.append(_table(rows, [42 * mm, 33 * mm, W - 75 * mm], st))
    else:
        out.append(Paragraph("No model or external intelligence results were attached to this analysis.", st["small"]))
    ur = r.get("url_report")
    if ur:
        d = ur.get("domain_info", {})
        reg = d.get("registration") or {}
        out.append(Paragraph("Website details", st["h2"]))
        rows = [["Domain", S(d.get("registered_domain"))], ["Host", S(d.get("host"))],
                ["Resolves to", S(", ".join(d.get("resolved_ips") or []) or "does not resolve / not checked")],
                ["Registered", S(f"{reg.get('created') or 'unknown'} ({reg.get('age_label')})" if reg.get("created") else (reg.get("detail") or "not available"))],
                ["Registrar", S(reg.get("registrar") or "unknown")]]
        rd = ur.get("redirects") or {}
        rows.append(["Redirects", S(" → ".join(h["url"] for h in rd.get("chain", [])) + (f" (final: {rd['final_url']})" if rd.get("final_url") else "") if rd.get("performed") else rd.get("detail", "not followed"))])
        sl = ur.get("ssl") or {}
        rows.append(["TLS certificate", S(f"valid; issuer {sl.get('issuer')}; {sl.get('days_remaining')} days left" if sl.get("valid") else (sl.get("detail") or "not inspected"))])
        out.append(_table(rows, [30 * mm, W - 30 * mm], st, header=False))
        if ur.get("checks"):
            out.append(Spacer(1, 4))
            out.append(_table([["Security check", "Result", "Detail"]] + [[S(c["label"]), S(c["status"].upper()), S(c["detail"], 220)] for c in ur["checks"]],
                              [45 * mm, 22 * mm, W - 67 * mm], st))
        nc = (ur.get("coverage") or {}).get("not_checked") or []
        if nc:
            out.append(Paragraph("Checks not performed", st["h2"]))
            for n in nc:
                out.append(Paragraph(S(f"{n['name']}: {n['reason']}"), st["bullet"], bulletText="•"))
    tactics = r.get("detected_tactics") or []
    if tactics:
        out.append(Paragraph("Manipulation tactics (rule-based)", st["h2"]))
        out.append(_table([["Tactic", "Why it matters"]] + [[S(x["label"]), S(x["explanation"])] for x in tactics], [40 * mm, W - 40 * mm], st))
    if r.get("investigation"):
        inv = r["investigation"]
        out.append(Paragraph("Relationships between evidence", st["h2"]))
        out.append(Paragraph(S(inv.get("relationship_caveat")), st["small"]))
        rel = [e for e in inv["graph"]["edges"] if e["type"] == "similar_wording"]
        shared = [n for n in inv["graph"]["nodes"] if n["kind"] == "entity" and len(n.get("evidence_ids", [])) >= 2]
        rows = [["Shared indicator", "Type", "Appears in"]] + [[S(n["label"]), S(n["type"]), S(", ".join(n["evidence_ids"]))] for n in shared]
        rows += [[S(e["label"]), S("wording"), S(f"{e['source']}, {e['target']}")] for e in rel]
        out.append(_table(rows, [W - 62 * mm, 25 * mm, 37 * mm], st) if len(rows) > 1 else Paragraph("No indicators were shared between items.", st["small"]))
        out.append(Paragraph("Individual evidence analysis", st["h2"]))
        for e in inv["evidence"]:
            a = e["analysis"]
            out.append(KeepTogether([Paragraph(f"<b>{S(e['id'])} · {S(e['type'])}</b> — {S(a['risk_level'].upper())} ({a['risk_score']}/100)", st["body"]),
                                     Paragraph(S(a.get("summary", ""), 500), st["small"]), Spacer(1, 3)]))
    qr = r.get("qr")
    if qr and qr.get("safety_note"):
        out.append(Paragraph(S(qr["safety_note"]), st["small"]))
    return out


def _risk_section(t, r, st, W):
    out = [_chip(r.get("risk_level", "low"), r.get("risk_score", 0), st), Spacer(1, 3)]
    sb = r.get("score_breakdown")
    if sb:
        rows = [["ML + rule score", S(f"{sb['ml_and_rules']}/100")],
                ["AI likelihood", S(f"{sb['ai_likelihood']}/100 (weight {int(sb['ai_weight'] * 100)}%)" if sb.get("ai_likelihood") is not None else "not available")]]
        rows += [["Adjustment", S(a)] for a in sb.get("adjustments", [])]
        rows.append(["Final score", S(f"{sb['final']}/100")])
        out += [_table(rows, [40 * mm, W - 40 * mm], st, header=False), Paragraph(S(sb.get("note")), st["small"])]
    ur = r.get("url_report")
    if ur and ur.get("score_reasons"):
        out.append(_table([["Contributing factor", "Points", "Source"]] + [[S(x["label"]), S(f"+{x['points']}"), S(x["source"])] for x in ur["score_reasons"]],
                          [W - 70 * mm, 18 * mm, 52 * mm], st))
        if ur.get("threats"):
            out.append(Paragraph("A confirmed listing by an external source sets a minimum score of 90.", st["small"]))
    inv = r.get("investigation")
    if inv:
        o = inv["overall"]
        out += [Paragraph(S(o["method"]), st["small"]),
                _table([["Highest individual score", S(o["base"])], ["Corroboration bonus", S(f"+{o['corroboration_bonus']}")], ["Overall", S(f"{o['risk_score']}/100")]],
                       [50 * mm, W - 50 * mm], st, header=False)]
    q = r.get("qr")
    if q and len(q.get("codes", [])) > 1:
        out.append(_table([["QR code", "Type", "Score"]] + [[S(c["raw"], 80), S(c["label"]), S(f"{c['risk_score']} ({c['risk_level']})")] for c in q["codes"]],
                          [W - 70 * mm, 38 * mm, 32 * mm], st))
    out.append(Paragraph("Scale: 0-30 Low · 31-60 Medium · 61-85 High · 86-100 Critical.", st["small"]))
    return out


def _indicator_section(r, st, W):
    out = []
    ind = r.get("risk_indicators") or []
    if ind:
        out.append(_table([["Indicator", "Explanation"]] + [[S(i["label"]), S(i["explanation"], 400)] for i in ind], [55 * mm, W - 55 * mm], st))
    hl = r.get("highlights") or []
    if hl:
        out.append(Paragraph("Suspicious sentences in the message", st["h2"]))
        rows = [["Sentence", "Why it is suspicious"]]
        for h in hl:
            why = " ".join(f"[{'AI, unverified' if x['source'] == 'ai' else 'rule'}] {x['text']}" for x in h["reasons"])
            rows.append([S(h["text"], 300), S(why, 500)])
        out.append(_table(rows, [W * 0.42, W * 0.58], st))
    if not ind and not hl:
        out.append(Paragraph("No specific suspicious indicators were recorded.", st["small"]))
    return out


# ----------------------------------------------------------------- store / retrieve
def generate_and_store(analysis_id: int, input_type: str, created_at: str, result: dict):
    os.makedirs(REPORT_DIR, exist_ok=True)
    rid = report_id_for(analysis_id, created_at)
    pdf = build_report_pdf(analysis_id, created_at, input_type, result, rid)
    path = os.path.join(REPORT_DIR, f"{rid}.pdf")
    with open(path, "wb") as fh:
        fh.write(pdf)
    db.save_report_record(rid, analysis_id, input_type, path)
    return rid, path

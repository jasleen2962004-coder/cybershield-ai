"""
Curated, static incident-response playbooks (the backbone of the Incident Assistant).
Everything here works with no API key. Gemini may only REORDER these steps and add short
notes - it can never add steps or links. Resources are a fixed list: no model-written URLs.
"""

WARNING = ("Never type your OTP, password, PIN, CVV or full card number into this form or tell them to anyone - "
           "CyberShield will not ask for them. Describe what happened in words only.")

INCIDENT_TYPES = {
    "phishing_link": {"label": "Phishing link clicked", "icon": "Link2",
                      "description": "You opened a link from a message, email or ad that may have been fake."},
    "account_hacked": {"label": "Social media / online account hacked", "icon": "UserX",
                       "description": "Someone else may be controlling one of your accounts."},
    "otp_shared": {"label": "OTP shared accidentally", "icon": "KeyRound",
                   "description": "You gave a one-time code to someone you now doubt."},
    "money_deducted": {"label": "Money deducted from bank account", "icon": "Banknote",
                       "description": "You see a debit you did not make or approve."},
    "data_leaked": {"label": "Personal information leaked", "icon": "FileWarning",
                    "description": "Your details were exposed in a breach or shared with a fraudster."},
    "device_infected": {"label": "Computer may be infected", "icon": "Bug",
                        "description": "Your computer behaves strangely or you ran something untrusted."},
    "payment_request": {"label": "Suspicious payment request", "icon": "HandCoins",
                        "description": "Someone is pressuring you to pay, or you already paid."},
}

_WHEN = {"key": "when", "label": "When did it happen?", "kind": "select",
         "options": [("last_hour", "Within the last hour"), ("today", "Earlier today"), ("days", "1-3 days ago"), ("older", "More than 3 days ago")]}
_SERVICE = {"key": "service", "label": "Which account, app or service is involved? (name only)", "kind": "text", "max": 100}
_DEVICE = {"key": "device", "label": "Which device was used?", "kind": "select",
           "options": [("phone", "Phone"), ("laptop", "Laptop / desktop"), ("shared", "Shared or public computer"), ("unsure", "Not sure")]}
_MONEY = {"key": "money_moved", "label": "Has any money left your account or been paid?", "kind": "select",
          "options": [("no", "No"), ("yes", "Yes"), ("unsure", "Not sure")]}
_ENTERED = {"key": "entered", "label": "What did you type or share? (tick the kinds - do NOT write the actual values)", "kind": "multi",
            "options": [("username", "Username / email / phone"), ("password", "A password"), ("otp", "An OTP / verification code"),
                        ("card", "Card details"), ("upi_pin", "UPI / banking PIN"), ("id_docs", "ID documents (Aadhaar, PAN, passport...)"),
                        ("remote_access", "Allowed remote access / installed an app"), ("nothing", "Nothing - I only clicked or opened")]}
_DONE = {"key": "already_did", "label": "What have you already done?", "kind": "multi",
         "options": [("contacted_bank", "Contacted my bank / provider"), ("changed_password", "Changed the password"),
                     ("blocked_card", "Blocked card / UPI"), ("reported", "Reported it to the authorities"),
                     ("scanned", "Scanned the device"), ("nothing", "Nothing yet")]}
_DETAILS = {"key": "details", "label": "Anything else that happened? (optional, no secrets)", "kind": "text", "max": 500, "long": True}

COMMON_TAIL = [_WHEN, _SERVICE, _DEVICE, _MONEY, _ENTERED, _DONE, _DETAILS]

# Type-specific extra questions (inserted before the common ones)
EXTRA_QUESTIONS = {
    "phishing_link": [{"key": "channel", "label": "How did the link reach you?", "kind": "select",
                       "options": [("sms", "SMS"), ("whatsapp", "WhatsApp / messenger"), ("email", "Email"), ("social", "Social media / ad"), ("call", "Phone call"), ("other", "Other")]},
                      {"key": "page_asked", "label": "Did the page ask you to log in or pay?", "kind": "select",
                       "options": [("yes", "Yes"), ("no", "No"), ("unsure", "Not sure")]}],
    "account_hacked": [{"key": "access", "label": "What is happening?", "kind": "select",
                        "options": [("locked_out", "I am locked out"), ("posting", "It posts/messages without me"), ("changed", "Email/phone/password changed"), ("alerts", "I got a strange login alert")]}],
    "otp_shared": [{"key": "otp_for", "label": "What was the code for?", "kind": "select",
                    "options": [("bank", "Bank / card / UPI"), ("account", "Email or social account"), ("sim", "SIM / phone number"), ("other", "Not sure / other")]}],
    "money_deducted": [{"key": "channel_debit", "label": "How was the money taken?", "kind": "select",
                        "options": [("upi", "UPI"), ("card", "Card"), ("netbanking", "Net banking / transfer"), ("unknown", "I don't know")]}],
    "data_leaked": [{"key": "leak_kind", "label": "What kind of information was exposed?", "kind": "multi",
                     "options": [("contact", "Phone / email / address"), ("id_docs", "ID numbers or documents"), ("financial", "Bank / card details"), ("credentials", "Login credentials"), ("photos", "Private photos or messages")]}],
    "device_infected": [{"key": "symptoms", "label": "What do you notice?", "kind": "multi",
                         "options": [("slow", "Very slow / popups"), ("unknown_apps", "Programs I don't recognise"), ("files_locked", "Files locked / ransom note"), ("webcam", "Webcam/mic light on"), ("browser", "Browser redirects / new toolbars")]}],
    "payment_request": [{"key": "paid", "label": "Have you already paid?", "kind": "select",
                         "options": [("no", "No - I'm deciding"), ("partial", "Paid part of it"), ("yes", "Yes, I paid")]},
                        {"key": "pretext", "label": "What reason were you given?", "kind": "select",
                         "options": [("authority", "Police / bank / government / courier"), ("family", "Relative or friend in trouble"), ("job", "Job / fee / deposit"), ("invest", "Investment / prize"), ("other", "Other")]}],
}

STEP_LIBRARY = {
    "stop_contact": ("immediate", "Stop talking to the other party",
                     "Do not reply, call back, click anything else or send more money. Block the number/profile after you have saved the evidence."),
    "keep_evidence": ("immediate", "Save the evidence",
                      "Take screenshots of messages, the sender's number/ID, links, payment confirmations and dates. Do not delete anything - you will need it for a report."),
    "contact_bank": ("immediate", "Call your bank through an official channel",
                     "Use the number printed on your card, the bank's official app or website - never a number from the suspicious message. Ask them to block the card/UPI/net banking, flag the unauthorised transactions and start a dispute."),
    "block_instruments": ("immediate", "Block the affected card, UPI or net-banking access",
                          "Do it through your bank's official app, website or customer-care number. Ask for a replacement card and re-register UPI afterwards on a clean device."),
    "review_transactions": ("immediate", "Review recent transactions",
                            "Check the last 30 days of statements for every account that could be linked (bank, wallets, cards). Write down date, amount and reference for each unknown item."),
    "secure_sim": ("immediate", "Check your phone number and SIM",
                   "If you suddenly lose signal or get SIM-change alerts, contact your mobile operator through its official channel immediately - your number receives your OTPs."),
    "change_password": ("protect", "Change passwords from a clean device",
                        "Use a device you trust (not the possibly-infected one). Choose a long, unique password for each affected account and for your email. Use a password manager."),
    "enable_2fa": ("protect", "Turn on two-step verification",
                   "Prefer an authenticator app or security key over SMS codes. Save the backup codes offline."),
    "signout_sessions": ("protect", "Sign out all other sessions and devices",
                         "In the account's security settings, sign out everywhere and remove devices you do not recognise."),
    "review_recovery": ("protect", "Review recovery email and phone",
                        "Make sure the recovery email, phone number and security questions are yours - attackers often change them to keep access."),
    "revoke_apps": ("protect", "Remove unknown connected apps",
                    "Review 'apps with access to your account' and 'login with...' permissions and revoke anything you do not recognise."),
    "warn_contacts": ("protect", "Warn your contacts",
                      "Tell friends and family through another channel not to click links or send money if they received messages from your account."),
    "scan_device": ("protect", "Scan the device with a trusted security tool",
                    "Update the operating system, run a full scan with the built-in or a reputable antivirus, and remove software you did not install."),
    "disconnect": ("immediate", "Disconnect the device from the network",
                   "Turn off Wi-Fi / unplug the cable so a possible attacker or ransomware cannot spread or send data. Do not pay any ransom demand."),
    "revoke_remote": ("immediate", "Remove remote-access tools",
                      "Uninstall remote-control apps (AnyDesk, TeamViewer, QuickSupport and similar) that someone asked you to install, and restart the device."),
    "backup_reset": ("protect", "Back up important files and consider a clean reinstall",
                     "Copy only documents/photos (not programs) to external storage, then consider resetting the device if the scan finds malware or you cannot trust it."),
    "check_breach": ("protect", "Check whether your email appears in known breaches",
                     "Use a reputable breach-notification service (see resources) and change the password anywhere you reused the exposed one."),
    "protect_identity": ("protect", "Protect your identity documents",
                         "If ID numbers or documents were exposed, watch for new accounts, loans or SIM cards in your name and ask the relevant issuer how to lock or re-issue them."),
    "report_authorities": ("report", "Report the incident",
                           "File a report with the cybercrime authority for your country (see the resources list). Do it quickly, especially if money moved - early reports improve the chance of a freeze."),
    "report_platform": ("report", "Report to the platform or provider",
                        "Use the provider's official 'hacked account' or 'report scam' form. Report the phishing message/number to the carrier or platform."),
    "verify_request": ("immediate", "Verify the request independently",
                       "Contact the supposed requester using a number or website you already trust. Real police, banks, government offices and employers do not demand instant payment or secrecy."),
    "monitor": ("monitor", "Monitor for the next 30 days",
                "Check statements, login alerts and credit/identity notices regularly. Keep alerts switched on for bank, email and primary accounts."),
}

PLAYBOOK_STEPS = {
    "phishing_link": ["stop_contact", "keep_evidence", "disconnect_if_download", "change_password", "enable_2fa", "signout_sessions", "contact_bank", "scan_device", "report_platform", "report_authorities", "monitor"],
    "account_hacked": ["keep_evidence", "change_password", "signout_sessions", "review_recovery", "enable_2fa", "revoke_apps", "warn_contacts", "contact_bank", "report_platform", "report_authorities", "monitor"],
    "otp_shared": ["contact_bank", "block_instruments", "secure_sim", "review_transactions", "change_password", "signout_sessions", "enable_2fa", "keep_evidence", "report_authorities", "monitor"],
    "money_deducted": ["contact_bank", "block_instruments", "review_transactions", "keep_evidence", "report_authorities", "change_password", "enable_2fa", "scan_device", "monitor"],
    "data_leaked": ["keep_evidence", "check_breach", "change_password", "enable_2fa", "protect_identity", "review_transactions", "report_platform", "report_authorities", "monitor"],
    "device_infected": ["disconnect", "revoke_remote", "keep_evidence", "scan_device", "backup_reset", "change_password", "enable_2fa", "review_transactions", "report_authorities", "monitor"],
    "payment_request": ["stop_contact", "verify_request", "keep_evidence", "contact_bank", "block_instruments", "revoke_remote", "report_authorities", "monitor"],
}

# Which steps appear only in some situations: key -> predicate(answers + incident_type)
def _entered(a):
    return set(a.get("entered") or [])


def _money_risk(a):
    return (a.get("money_moved") in ("yes", "unsure") or bool(_entered(a) & {"otp", "card", "upi_pin"})
            or a.get("paid") in ("partial", "yes") or a.get("otp_for") == "bank")


STEP_CONDITIONS = {
    "contact_bank": lambda a: a["incident_type"] in ("otp_shared", "money_deducted") or _money_risk(a),
    "block_instruments": lambda a: a["incident_type"] in ("otp_shared", "money_deducted") or _money_risk(a),
    "secure_sim": lambda a: a.get("otp_for") in ("sim", "bank", "account") or "otp" in _entered(a),
    "revoke_remote": lambda a: "remote_access" in _entered(a),
    "disconnect_if_download": lambda a: "remote_access" in _entered(a),
}
STEP_LIBRARY["disconnect_if_download"] = ("immediate", "Disconnect the device if you installed something",
                                          "You said you allowed remote access or installed an app. Turn off Wi-Fi / unplug the cable now, then remove that software and run a scan.")

RESOURCES = [
    {"key": "in_portal", "label": "National Cyber Crime Reporting Portal (India)", "url": "https://cybercrime.gov.in", "region": "IN", "verify_locally": False,
     "note": "Official portal to report cyber fraud and online crime in India."},
    {"key": "in_1930", "label": "National Cyber Crime Helpline 1930 (India)", "url": None, "region": "IN", "verify_locally": False,
     "note": "Dial 1930 quickly after a financial fraud - early reporting helps banks hold funds."},
    {"key": "in_cert", "label": "CERT-In (Indian Computer Emergency Response Team)", "url": "https://www.cert-in.org.in", "region": "IN", "verify_locally": True,
     "note": "National agency for cyber-security incidents; see its site for current reporting instructions."},
    {"key": "in_sanchar", "label": "Sanchar Saathi (Dept. of Telecommunications, India)", "url": "https://sancharsaathi.gov.in", "region": "IN", "verify_locally": True,
     "note": "Report suspicious calls/messages and check or block mobile connections in your name."},
    {"key": "in_rbi", "label": "RBI complaint management (India)", "url": "https://cms.rbi.org.in", "region": "IN", "verify_locally": True,
     "note": "Escalate if your bank does not resolve an unauthorised transaction."},
    {"key": "us_ic3", "label": "FBI Internet Crime Complaint Center (IC3)", "url": "https://www.ic3.gov", "region": "US", "verify_locally": False, "note": "Report internet crime in the United States."},
    {"key": "us_ftc", "label": "FTC ReportFraud", "url": "https://reportfraud.ftc.gov", "region": "US", "verify_locally": False, "note": "Report scams to the US Federal Trade Commission."},
    {"key": "us_idtheft", "label": "IdentityTheft.gov", "url": "https://www.identitytheft.gov", "region": "US", "verify_locally": True, "note": "Recovery plan for identity theft in the US."},
    {"key": "uk_fraud", "label": "Action Fraud / Report Fraud (UK)", "url": "https://www.actionfraud.police.uk", "region": "UK", "verify_locally": True, "note": "UK fraud and cybercrime reporting - check the current service name locally."},
    {"key": "hibp", "label": "Have I Been Pwned", "url": "https://haveibeenpwned.com", "region": "Global", "verify_locally": False, "note": "Check whether your email appears in known data breaches."},
    {"key": "google_sec", "label": "Google Account security checkup", "url": "https://myaccount.google.com/security", "region": "Global", "verify_locally": True, "note": "Review devices, sign-ins and recovery options for a Google account."},
    {"key": "ms_sec", "label": "Microsoft account security", "url": "https://account.microsoft.com/security", "region": "Global", "verify_locally": True, "note": "Review sign-in activity and security options."},
    {"key": "meta_hacked", "label": "Facebook / Instagram hacked-account help", "url": "https://www.facebook.com/hacked", "region": "Global", "verify_locally": True, "note": "Official recovery flow; Instagram has its own help page."},
]

TYPE_RESOURCES = {
    "phishing_link": ["in_portal", "in_cert", "hibp", "us_ftc"],
    "account_hacked": ["google_sec", "ms_sec", "meta_hacked", "in_portal", "hibp"],
    "otp_shared": ["in_1930", "in_portal", "in_rbi", "in_sanchar", "us_ftc"],
    "money_deducted": ["in_1930", "in_portal", "in_rbi", "us_ic3", "uk_fraud"],
    "data_leaked": ["hibp", "in_portal", "in_cert", "us_idtheft", "in_sanchar"],
    "device_infected": ["in_cert", "in_portal", "us_ic3"],
    "payment_request": ["in_1930", "in_portal", "us_ftc", "uk_fraud", "in_sanchar"],
}


def questions_for(incident_type: str) -> list:
    qs = EXTRA_QUESTIONS.get(incident_type, []) + COMMON_TAIL
    out = []
    for q in qs:
        q = dict(q)
        if "options" in q:
            q["options"] = [{"value": v, "label": l} for v, l in q["options"]]
        out.append(q)
    return out


def resources_for(incident_type: str) -> list:
    by_key = {r["key"]: r for r in RESOURCES}
    return [by_key[k] for k in TYPE_RESOURCES.get(incident_type, []) if k in by_key]


def build_steps(incident_type: str, answers: dict) -> list:
    ctx = dict(answers, incident_type=incident_type)
    steps = []
    for key in PLAYBOOK_STEPS[incident_type]:
        cond = STEP_CONDITIONS.get(key)
        if cond and not cond(ctx):
            continue
        phase, title, detail = STEP_LIBRARY[key]
        steps.append({"key": key, "phase": phase, "title": title, "detail": detail})
    return steps

# CyberShield Browser Protection (Chromium, Manifest V3)

Warns you about **confirmed** phishing/malware sites by asking *your own* CyberShield backend. No API keys are stored in the extension; there are no content scripts, no remote code and no `eval`. Extension pages run under `script-src 'self'; object-src 'none'; base-uri 'none'`.

## Install (unpacked)
1. Start the backend (`cd backend && uvicorn main:app --port 8000`).
2. Open `chrome://extensions` (or `edge://extensions`), enable **Developer mode**, **Load unpacked**, pick this `browser-extension/` folder.
3. Open the extension **Options**. Default backend is `http://localhost:8000`. Any other backend asks once for permission to contact that origin (only the origin you type is requested).

## What it does
| Backend verdict | Extension behaviour |
|---|---|
| `confirmed` (listed by threat intel) | Full warning page with reasons: **Go back to safety** / **Continue anyway** |
| `suspicious` (heuristics/ML, risk 61+) | Softer confirmation screen - never auto-blocked |
| `caution` (risk 31-60) | No interruption (interrupts only at *High* sensitivity) |
| `low` / `unknown` | No interruption. Never labelled "safe": it says *No known threats found* or *threat-intel unavailable* |
| backend unreachable / timeout / rate limit | "Unable to check" state - **never** treated as safe |

Skipped without contacting the backend: `chrome://`, extension pages, `file:`, non-http(s), `localhost`, private/link-local IPs, single-label intranet names, URLs with embedded credentials, your allowlist, and the backend itself.

## Permissions (minimal)
- `storage` - settings and the capped warning history.
- `webNavigation` - top-level navigation start events.
- `activeTab` - lets the popup read the URL of the tab you opened it on.
- `host_permissions`: only `localhost:8000` / `127.0.0.1:8000`; any other backend is an **optional** permission you grant on the Options page.

## Privacy
- Visited URLs are sent **to your own backend**, and from there to the reputation services *it* is configured with (VirusTotal, URLhaus, ...). The fragment is always removed; the query string is removed unless you enable it.
- The backend check is passive: it never contacts the visited site, writes no History row and no PDF.
- Only **warnings** are stored locally (host, verdict, reasons, time; max 50; **Clear** button). The latest result per tab is kept in session (memory) storage for the popup and discarded when the tab or browser closes. Ordinary browsing is never recorded.

## Real limitations
- MV3 cannot block synchronously. The check starts on `webNavigation.onBeforeNavigate` and the tab is then redirected to the warning page; **it cannot guarantee that no request reaches the site first**, especially if the backend is slow.
- "No known threats found" means no configured source lists the URL. It is not a safety guarantee. New phishing pages are often unlisted.
- If production `CORS_ORIGINS` is restricted, add the extension origin `chrome-extension://<extension-id>` (shown on `chrome://extensions`). Requests from an extension with host permission usually bypass CORS, but a locked-down proxy may still need it.
- "Continue anyway" skips checks for that host for 5 minutes (stored in session storage only).

## Tests
```
cd browser-extension && node --test tests/decision.test.mjs
```
Covers decision logic: confirmed vs suspicious vs caution vs low/unknown, error states, skip rules, allowlist, URL minimisation.

## Manual test checklist (load unpacked)
Backend running with `INTEL_AUTO_REFRESH=true` and keys optional.
- [ ] Load unpacked succeeds with no errors on `chrome://extensions`; icon and popup appear.
- [ ] Options: **Test connection** says reachable; save works; a wrong URL shows an error.
- [ ] Open `https://example.com`: popup shows *No known threats found* or *Unknown*, never "safe"; no interruption.
- [ ] Pick a currently listed URL from the app's **Threat Intel** page (feed item; do **not** visit it from a normal tab first) -> full warning page. **Go back to safety** returns to the previous page (or a new tab); **Continue anyway** asks to confirm, then loads.
- [ ] Open `http://localhost:5173` and `chrome://settings`: popup says *Not checked*; no network call to the backend (check backend logs).
- [ ] Stop the backend, open a new public site: page loads, popup shows **Unable to check** and "NOT marked safe".
- [ ] Options: manual-only mode -> no automatic checks; **Manual URL check** in the popup still works.
- [ ] Add a domain to the allowlist -> never checked.
- [ ] Warning history lists only warnings; **Clear** empties it; **Clear all** resets settings.
- [ ] Backend History page shows **no** new rows after browsing (extension checks are not recorded).

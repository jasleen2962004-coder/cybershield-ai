import test from 'node:test'
import assert from 'node:assert/strict'
import { DEFAULTS, decide, isAllowlisted, normaliseBackend, parseAllowlist, planNavigation, prepareUrl, shouldSkipUrl } from '../lib/decision.js'

const ok = (data) => ({ ok: true, data })
const S = (over = {}) => ({ ...DEFAULTS, ...over })

test('confirmed threat -> block, reasons name the source', () => {
  const d = decide(ok({ verdict: 'confirmed', confirmed: [{ source: 'URLhaus', detail: 'malware' }], suspicious: [] }), S())
  assert.equal(d.action, 'block'); assert.match(d.reasons[0], /URLhaus/)
})
test('confirmed always blocks, even at low sensitivity', () => {
  assert.equal(decide(ok({ verdict: 'confirmed', confirmed: [], suspicious: [] }), S({ sensitivity: 'low' })).action, 'block')
})
test('suspicious -> confirm (soft screen), never block', () => {
  const d = decide(ok({ verdict: 'suspicious', confirmed: [], suspicious: [{ label: 'New domain', explanation: 'young' }] }), S())
  assert.equal(d.action, 'confirm'); assert.notEqual(d.action, 'block')
})
test('suspicious at low sensitivity -> allow; caution only interrupts at high', () => {
  assert.equal(decide(ok({ verdict: 'suspicious', confirmed: [], suspicious: [] }), S({ sensitivity: 'low' })).action, 'allow')
  assert.equal(decide(ok({ verdict: 'caution', confirmed: [], suspicious: [] }), S()).action, 'allow')
  assert.equal(decide(ok({ verdict: 'caution', confirmed: [], suspicious: [] }), S({ sensitivity: 'high' })).action, 'confirm')
})
test('low and unknown never interrupt, and are never labelled "safe"', () => {
  for (const v of ['low', 'unknown']) {
    const d = decide(ok({ verdict: v, confirmed: [], suspicious: [] }), S())
    assert.equal(d.action, 'allow'); assert.doesNotMatch(d.label, /\bsafe\b/i)
  }
})
test('backend failure -> error state, never allow-as-safe', () => {
  for (const r of [{ ok: false, error: 'Cannot reach the CyberShield backend.' }, { ok: false }, null, undefined, { ok: true }]) {
    const d = decide(r, S()); assert.equal(d.action, 'error'); assert.equal(d.verdict, 'error'); assert.match(d.label, /unable/i)
  }
})
test('unrecognised verdict -> error', () => { assert.equal(decide(ok({ verdict: 'weird' }), S()).action, 'error') })

test('skip: non-web schemes, extension pages, credentials', () => {
  for (const u of ['chrome://settings', 'chrome-extension://abc/x.html', 'about:blank', 'file:///etc/passwd', 'ftp://example.com', 'javascript:alert(1)', 'data:text/html,hi', 'not a url', 'https://user:pw@example.com/'])
    assert.equal(shouldSkipUrl(u).skip, true, u)
})
test('skip: localhost, private and link-local addresses, intranet names', () => {
  for (const u of ['http://localhost:3000', 'http://127.0.0.1/', 'http://10.1.2.3/', 'http://192.168.0.1/', 'http://172.16.5.5/', 'http://169.254.1.1/', 'http://[::1]/', 'http://[fd00::1]/', 'http://router.local/', 'http://intranet/', 'http://a.internal/'])
    assert.equal(shouldSkipUrl(u).skip, true, u)
  assert.equal(shouldSkipUrl('http://172.32.0.1/').skip, false) // outside 172.16/12
})
test('public http(s) URLs are checked; own backend is skipped', () => {
  assert.equal(shouldSkipUrl('https://example.com/a?b=1').skip, false)
  assert.equal(shouldSkipUrl('http://8.8.8.8/').skip, false)
  assert.deepEqual(shouldSkipUrl('http://example.org:8000/x', S({ backendUrl: 'http://example.org:8000' })), { skip: true, reason: 'own-backend' })
})
test('allowlist matches domain and subdomains only', () => {
  assert.equal(isAllowlisted('https://mail.example.com/', ['example.com']), true)
  assert.equal(isAllowlisted('https://example.com/', ['*.example.com']), true)
  assert.equal(isAllowlisted('https://badexample.com/', ['example.com']), false)
})
test('planNavigation: off / manual-only / skip / allowlist / check', () => {
  assert.equal(planNavigation('https://example.com/', S({ autoCheck: false })).action, 'skip')
  assert.equal(planNavigation('https://example.com/', S({ manualOnly: true })).action, 'skip')
  assert.equal(planNavigation('chrome://x', S()).action, 'skip')
  assert.equal(planNavigation('https://a.example.com/', S({ allowlist: ['example.com'] })).reason, 'allowlisted')
  assert.equal(planNavigation('https://example.com/', S()).action, 'check')
})
test('prepareUrl strips fragment, and the query unless opted in', () => {
  assert.equal(prepareUrl('https://e.com/p?token=1#frag'), 'https://e.com/p')
  assert.equal(prepareUrl('https://e.com/p?a=1#frag', { sendQuery: true }), 'https://e.com/p?a=1')
})
test('settings helpers', () => {
  assert.equal(normaliseBackend('http://localhost:8000/api/'), 'http://localhost:8000')
  assert.throws(() => normaliseBackend('ftp://x'))
  assert.deepEqual(parseAllowlist('Example.com,\n*.foo.org  bad_entry'), ['example.com', 'foo.org'])
})

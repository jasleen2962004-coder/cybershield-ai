const id = new URLSearchParams(location.search).get('id')
const $ = (i) => document.getElementById(i)

async function main() {
  const key = `w:${id}`
  const info = id ? (await chrome.storage.session.get(key))[key] : null
  if (!info) { $('title').textContent = 'Warning expired'; $('why').textContent = 'The details of this warning are no longer available. Close this tab or go back.'; $('go').hidden = true; return }
  const block = info.kind === 'block'
  $('box').classList.add(info.kind)
  $('title').textContent = block ? `Dangerous site blocked: ${info.host}` : `Be careful: ${info.host}`
  $('why').textContent = block
    ? 'This address is listed by a threat-intelligence source as malicious (phishing or malware). Entering passwords or payment details here is very risky.'
    : 'This address shows signals often seen on scam or phishing sites. It is not confirmed as malicious - you decide whether to continue.'
  for (const r of info.reasons) { const li = document.createElement('li'); li.textContent = r; $('reasons').append(li) }
  $('meta').textContent = `Status: ${info.label}${info.score != null ? ` · risk ${info.score}/100` : ''}${info.checkedAt ? ` · checked ${new Date(info.checkedAt).toLocaleString()}` : ''}`
  $('back').addEventListener('click', async () => {
    if (history.length > 1) { history.back(); return }
    const tab = await chrome.tabs.getCurrent()
    await chrome.tabs.create({})
    if (tab?.id != null) chrome.tabs.remove(tab.id)
  })
  $('go').addEventListener('click', async () => {
    if (block && !confirm(`This site is listed as malicious. Continue to ${info.host} anyway?`)) return
    await chrome.runtime.sendMessage({ type: 'allow-once', host: info.host })
    location.replace(info.url)
  })
}
main()

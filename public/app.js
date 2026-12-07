import { analyse } from './ip-utils.js'

const $ = s => document.querySelector(s)
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]))
const isDesktop = () => matchMedia('(min-width:1024px)').matches

/* ================= Sources (mode navigateur, si le proxy est absent) ================= */
async function get(url, { ms = 9000, notFoundOk = false } = {}) {
  const c = new AbortController(), t = setTimeout(() => c.abort(), ms), t0 = performance.now()
  try {
    const r = await fetch(url, { signal: c.signal, headers: { Accept: 'application/json, application/rdap+json' } })
    const txt = await r.text(); let data
    try { data = JSON.parse(txt) } catch { data = txt }
    const ok = r.ok || (notFoundOk && r.status === 404)
    return { ok, http_status: r.status, ms: Math.round(performance.now() - t0), data }
  } catch (e) {
    return { ok: false, ms: Math.round(performance.now() - t0), error: e.name === 'AbortError' ? 'timeout' : 'erreur réseau (CORS ou bloqueur ?)' }
  } finally { clearTimeout(t) }
}
const RS = '&sourceapp=ip-check'
const SOURCES = [
  ['ipwho.is', 'Géoloc, FAI, ASN, fuseau', ip => get(`https://ipwho.is/${ip}`)],
  ['ipapi.co', 'Géoloc, devise, langues', ip => get(`https://ipapi.co/${ip}/json/`)],
  ['ipinfo.io', 'Géoloc, org, hostname', ip => get(`https://ipinfo.io/${ip}/json`)],
  ['rdap', 'Whois officiel (RIR)', ip => get(`https://rdap.org/ip/${ip}`)],
  ['reverse_dns', 'PTR via Google DNS', (ip, a) => get(`https://dns.google/resolve?name=${a.reverse_pointer}&type=PTR`)],
  ['shodan_internetdb', 'Ports ouverts, CVE, tags', ip => get(`https://internetdb.shodan.io/${ip}`, { notFoundOk: true })],
  ['ripestat_prefix', 'Préfixe annoncé + ASN', ip => get(`https://stat.ripe.net/data/prefix-overview/data.json?resource=${ip}${RS}`)],
  ['ripestat_abuse', 'Contact abuse', ip => get(`https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=${ip}${RS}`)],
  ['ripestat_rir', "Pays d'allocation RIR", ip => get(`https://stat.ripe.net/data/rir-stats-country/data.json?resource=${ip}${RS}`)],
  ['dnsbl', 'Listes noires spam (IPv4)', async (ip, a) => {
    if (a.version !== 4) return { ok: true, skipped: 'IPv4 uniquement' }
    const base = a.reverse_pointer.replace('.in-addr.arpa', ''), lists = ['bl.spamcop.net', 'dnsbl-1.uceprotect.net', 'psbl.surriel.com']
    const r = await Promise.all(lists.map(async l => {
      const x = await get(`https://dns.google/resolve?name=${base}.${l}&type=A`)
      const ans = x.data && Array.isArray(x.data.Answer) ? x.data.Answer : []
      return { list: l, listed: ans.length > 0, answer: ans.map(z => z.data), error: x.error }
    }))
    return { ok: true, data: r }
  }],
]
const DESC = Object.fromEntries(SOURCES.map(([n, d]) => [n, d]))
Object.assign(DESC, {
  'ip-api.com': 'Géoloc, proxy, hébergeur, mobile', tor_exit: 'Sorties Tor officielles', greynoise: 'Scanner / bruit Internet',
  abuseipdb: "Signalements d'abus", 'proxycheck.io': 'Détection VPN / proxy', ipqualityscore: 'Score de fraude, VPN, bot',
  virustotal: 'Réputation multi-antivirus',
})

/* ================= Synthèse ================= */
const pick = (o, path) => path.split('.').reduce((a, k) => a == null ? a : a[k], o)
const first = (...v) => v.find(x => x !== undefined && x !== null && x !== '')
function clean(o) { const r = {}; for (const k in o) if (o[k] !== undefined && o[k] !== null && o[k] !== '') r[k] = o[k]; return Object.keys(r).length ? r : undefined }
const yesNo = v => v === 'yes' ? true : v === 'no' ? false : undefined

function summarise(res, a) {
  const d = k => (res[k] && res[k].ok && res[k].data && typeof res[k].data === 'object' && res[k].data) || {}
  const ia = d('ip-api.com'), abd = pick(d('abuseipdb'), 'data') || {}, pc = d('proxycheck.io')[a.canonical] || {}
  const gn = d('greynoise'), vt = d('virustotal'), qs = d('ipqualityscore'), tor = d('tor_exit')
  const w = d('ipwho.is'), p = d('ipapi.co'), i = d('ipinfo.io'), sh = d('shodan_internetdb'), pf = d('ripestat_prefix')
  const ab = d('ripestat_abuse'), rr = d('ripestat_rir'), rd = d('rdap'), rv = d('reverse_dns')
  const asn = first(pick(pf, 'data.asns.0.asn'), pick(w, 'connection.asn'), p.asn && String(p.asn).replace('AS', ''))
  return clean({
    ip: a.canonical, version: 'IPv' + a.version, public: a.is_public,
    country: first(w.country, p.country_name, pc.country), country_code: first(w.country_code, p.country_code, i.country),
    region: first(w.region, p.region, i.region), city: first(w.city, p.city, i.city), postal: first(w.postal, p.postal, i.postal),
    latitude: first(w.latitude, p.latitude, i.loc && +i.loc.split(',')[0]), longitude: first(w.longitude, p.longitude, i.loc && +i.loc.split(',')[1]),
    timezone: first(pick(w, 'timezone.id'), p.timezone, i.timezone),
    isp: first(pick(w, 'connection.isp'), ia.isp, p.org), organisation: first(ia.org, pick(w, 'connection.org'), i.org, rd.name),
    asn: asn ? 'AS' + asn : undefined, as_holder: first(pick(pf, 'data.asns.0.holder'), ia.asname, p.org),
    announced_prefix: pick(pf, 'data.resource'), provider_range: pc.range,
    rir_network: first(rd.handle, rd.name), rir_country: pick(rr, 'data.located_resources.0.location'),
    abuse_contacts: pick(ab, 'data.abuse_contacts'),
    ptr: rv.Answer ? rv.Answer.map(x => String(x.data).replace(/\.$/, '')) : first(rv.ptr && rv.ptr.length ? rv.ptr : undefined, i.hostname, ia.reverse || undefined, sh.hostnames && sh.hostnames.length ? sh.hostnames : undefined),
    usage_type: abd.usageType, mobile: first(ia.mobile, qs.mobile),
    open_ports: sh.ports, vulns: sh.vulns, tags: sh.tags,
    blacklisted: Array.isArray(res.dnsbl && res.dnsbl.data) ? res.dnsbl.data.filter(x => x.listed).map(x => x.list) : undefined,
    threat: clean({
      tor_exit: first(tor.is_tor_exit, abd.isTor, qs.tor),
      vpn: first(qs.vpn, yesNo(pc.vpn), pc.type === 'VPN' ? true : undefined),
      proxy: first(yesNo(pc.proxy), qs.proxy, ia.proxy),
      hosting_datacenter: ia.hosting,
      abuseipdb_score: abd.abuseConfidenceScore, abuseipdb_reports: abd.totalReports,
      proxycheck_risk: pc.risk, ipqs_fraud_score: qs.fraud_score,
      greynoise: gn.classification ? `${gn.classification}${gn.name && gn.name !== 'unknown' ? ' (' + gn.name + ')' : ''}` : undefined,
      greynoise_noise: gn.noise, greynoise_riot: gn.riot,
      virustotal_malicious: pick(vt, 'last_analysis_stats.malicious'), virustotal_suspicious: pick(vt, 'last_analysis_stats.suspicious'),
      virustotal_reputation: vt.reputation,
    }),
  })
}

/* ================= Fiche (colonne de gauche) ================= */
const flag = cc => /^[A-Z]{2}$/.test(cc || '') ? String.fromCodePoint(...[...cc].map(c => 0x1F1A5 + c.charCodeAt(0))) : ''
const num = v => typeof v === 'number' && Number.isFinite(v)
const rows = list => {
  const r = list.filter(([, v]) => v !== undefined && v !== null && v !== '' && !(Array.isArray(v) && !v.length))
  return r.length ? '<dl>' + r.map(([k, v, cls, html]) => `<dt>${esc(k)}</dt><dd class="${cls || ''}">${html ? v : esc(Array.isArray(v) ? v.join(', ') : v)}</dd>`).join('') + '</dl>' : ''
}
const card = (title, body, extra = '') => body ? `<section class="card j6n-card"><h2>${esc(title)}${extra}</h2>${body}</section>` : ''
const yn = v => v === true ? 'oui' : v === false ? 'non' : v
const flagCls = v => v === true ? 'bad' : v === false ? 'ok' : ''

function renderSide(s, a) {
  const t = (s && s.threat) || {}
  // en-tête
  const where = s ? [s.city, s.region, s.country].filter(Boolean).filter((x, i, arr) => arr.indexOf(x) === i).join(', ') : ''
  const badges = [[`IPv${a.version}`], a.is_public ? ['Publique', 'success'] : ['Non routable', 'warning']]
  if (t.hosting_datacenter) badges.push(['Datacenter', 'warning'])
  if (t.vpn) badges.push(['VPN', 'danger'])
  if (t.proxy) badges.push(['Proxy', 'danger'])
  if (t.tor_exit) badges.push(['Tor', 'danger'])
  if (s && s.mobile) badges.push(['Mobile'])
  if (s && s.blacklisted && s.blacklisted.length) badges.push(['Liste noire', 'danger'])
  if (num(t.abuseipdb_reports) && t.abuseipdb_reports > 0) badges.push([`${t.abuseipdb_reports} signalement(s)`, 'danger'])
  $('#hero').innerHTML = `<div class="ip">${esc(a.canonical)}</div>
    <div class="where">${esc(flag(s && s.country_code))} ${esc(where || (a.is_public ? 'Localisation inconnue' : a.special_ranges.map(r => r.label).join(', ')))}${s && s.asn ? ' · ' + esc(s.asn) + (s.as_holder ? ' ' + esc(s.as_holder) : '') : ''}</div>
    <div class="badges">${badges.map(([l, c]) => `<span class="j6n-badge${c ? ' j6n-badge--' + c : ''}">${esc(l)}</span>`).join('')}</div>`

  let h = ''
  if (s && a.is_public) {
    const osm = num(s.latitude) && num(s.longitude)
      ? `<a href="https://www.openstreetmap.org/?mlat=${s.latitude}&amp;mlon=${s.longitude}#map=11/${s.latitude}/${s.longitude}" target="_blank" rel="noopener noreferrer">${esc(s.latitude)}, ${esc(s.longitude)}</a>` : undefined
    h += card('Localisation', rows([['Pays', s.country && `${s.country}${s.country_code ? ' (' + s.country_code + ')' : ''}`], ['Région', s.region], ['Ville', s.city],
      ['Code postal', s.postal], ['Coordonnées', osm, '', true], ['Fuseau', s.timezone]]))
    h += card('Réseau', rows([['FAI', s.isp], ['Organisation', s.organisation], ['ASN', s.asn && (s.as_holder ? `${s.asn} — ${s.as_holder}` : s.asn)],
      ['Préfixe annoncé', s.announced_prefix], ['Plage', s.provider_range], ['Réseau RIR', s.rir_network], ['Pays RIR', s.rir_country],
      ['Usage', s.usage_type], ['Reverse DNS', s.ptr], ['Abuse', s.abuse_contacts]]))
    // réputation : jauges + indicateurs
    const meter = (label, v, warn, bad) => num(v) ? `<div class="meter"><span>${esc(label)}</span><div class="j6n-progress" role="progressbar" aria-label="${esc(label)}" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${esc(v)}"><span class="j6n-progress__bar ${v >= bad ? 'bad' : v >= warn ? 'warn' : ''}" data-w="${Math.max(2, Math.min(100, v))}"></span></div><b>${esc(v)}</b></div>` : ''
    const meters = meter('AbuseIPDB', t.abuseipdb_score, 25, 75) + meter('proxycheck', t.proxycheck_risk, 33, 66) + meter('Fraude IPQS', t.ipqs_fraud_score, 50, 85)
    const vt = num(t.virustotal_malicious) ? `${t.virustotal_malicious} malveillant · ${t.virustotal_suspicious || 0} suspect` : undefined
    const vtCls = num(t.virustotal_malicious) ? (t.virustotal_malicious + (t.virustotal_suspicious || 0) > 0 ? 'bad' : 'ok') : ''
    const bl = s.blacklisted ? (s.blacklisted.length ? s.blacklisted.join(', ') : 'aucune') : undefined
    h += card('Réputation', (meters ? `<div class="meters">${meters}</div>` : '') + rows([
      ['Sortie Tor', yn(t.tor_exit), flagCls(t.tor_exit)], ['VPN', yn(t.vpn), flagCls(t.vpn)], ['Proxy', yn(t.proxy), flagCls(t.proxy)],
      ['Datacenter', yn(t.hosting_datacenter), t.hosting_datacenter ? 'warn' : ''], ['Mobile', yn(s.mobile)],
      ['Signalements 90 j', t.abuseipdb_reports, num(t.abuseipdb_reports) ? (t.abuseipdb_reports > 0 ? 'bad' : 'ok') : ''],
      ['GreyNoise', t.greynoise, /malicious/.test(t.greynoise || '') ? 'bad' : ''], ['Scanne Internet', yn(t.greynoise_noise), t.greynoise_noise ? 'warn' : ''],
      ['VirusTotal', vt, vtCls], ['Réputation VT', t.virustotal_reputation, num(t.virustotal_reputation) && t.virustotal_reputation < 0 ? 'bad' : ''],
      ['Listes noires', bl, s.blacklisted ? (s.blacklisted.length ? 'bad' : 'ok') : ''],
    ]))
    let exp = ''
    if (s.open_ports && s.open_ports.length) exp += `<p class="sub">Ports ouverts</p><div class="tags">${s.open_ports.map(p => `<span class="j6n-badge">${esc(p)}</span>`).join('')}</div>`
    if (s.vulns && s.vulns.length) exp += `<p class="sub">CVE connues (${s.vulns.length})</p><div class="tags">${s.vulns.map(v => /^CVE-\d{4}-\d{3,}$/.test(v)
      ? `<a class="j6n-badge j6n-badge--danger" href="https://nvd.nist.gov/vuln/detail/${v}" target="_blank" rel="noopener noreferrer">${v}</a>` : `<span class="j6n-badge j6n-badge--danger">${esc(v)}</span>`).join('')}</div>`
    if (s.tags && s.tags.length) exp += `<p class="sub">Tags Shodan</p><div class="tags">${s.tags.map(x => `<span class="j6n-badge">${esc(x)}</span>`).join('')}</div>`
    h += card('Exposition', exp || '<p class="empty">Aucun port ni CVE connu pour cette IP.</p>')
  }
  h += card('Adresse', rows([['Forme courte', a.canonical, 'mono'], ['Forme longue', a.expanded, 'mono'], ['Entier', a.integer, 'mono'], ['Hexadécimal', a.hex, 'mono'],
    ['Binaire', a.binary, 'mono'], ['Nom PTR', a.reverse_pointer, 'mono'], ['Classe', a.historic_class], ['Plages', a.special_ranges.map(r => `${r.label} (${r.cidr})`)]]))
  $('#sum').innerHTML = h
  // largeur des jauges via le CSSOM (les attributs style inline sont bloqués par la CSP)
  for (const f of document.querySelectorAll('#sum .j6n-progress__bar[data-w]')) f.style.setProperty('--j6n-value', f.dataset.w + '%')
}

function setSrc(name, st, txt, tip) {
  const li = document.querySelector(`[data-src="${CSS.escape(name)}"] .s`)
  if (li) { li.className = 's ' + st; li.textContent = txt; li.title = tip || '' }
}
function markSrc(n, r) {
  setSrc(n, r.skipped ? 'skip' : r.ok ? 'ok' : 'ko', r.skipped ? 'n/a' : r.ok ? (r.ms != null ? r.ms + ' ms' : 'ok') : (r.error || 'HTTP ' + r.http_status), r.skipped)
}
function listSrc(names) {
  $('#srcs').innerHTML = names.map(n => `<li data-src="${esc(n)}"><span>${esc(n)} <span class="empty">· ${esc(DESC[n] || '')}</span></span><span class="s wait">…</span></li>`).join('')
}
function countSrc(sources) {
  const v = Object.values(sources), ok = v.filter(r => r.ok && !r.skipped).length, ko = v.filter(r => !r.ok && !r.skipped).length, sk = v.filter(r => r.skipped).length
  $('#srccount').textContent = `${ok} ok${ko ? ` · ${ko} en échec` : ''}${sk ? ` · ${sk} ignorée(s)` : ''}`
}

/* ================= Explorateur JSON (DOM + textContent : jamais de HTML injecté) ================= */
let last = null, scope = [], openState = new Map(), matches = [], cur = -1
const pid = path => JSON.stringify(path)
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e }
function size(v) { if (!v || typeof v !== 'object') return 1; let n = 0; for (const k in v) n += size(v[k]); return n + 1 }
function defaultOpen(path, v) { const depth = path.length - scope.length; return depth < 2 || (depth < 3 && size(v) <= 60) }

function keyEl(k) {
  const f = document.createDocumentFragment()
  if (k === null) return f
  f.append(el('span', 'k', typeof k === 'number' ? String(k) : JSON.stringify(k)), el('span', 'p', ': '))
  return f
}
function leaf(k, v, path, comma) {
  const d = el('div', 'leaf'); d.dataset.path = pid(path)
  const cls = typeof v === 'string' ? 's' : typeof v === 'number' ? 'n' : 'l'
  d.append(keyEl(k), el('span', cls, v === undefined ? 'null' : JSON.stringify(v)))
  if (comma) d.append(el('span', 'p', ','))
  return d
}
function node(k, v, path, comma) {
  if (!v || typeof v !== 'object') return leaf(k, v, path, comma)
  const arr = Array.isArray(v), entries = arr ? v.map((x, i) => [i, x]) : Object.entries(v)
  const [o, c] = arr ? ['[', ']'] : ['{', '}']
  if (!entries.length) return leaf(k, arr ? [] : {}, path, comma)
  const det = el('details'); det.dataset.path = pid(path)
  const sum = el('summary'); sum.append(keyEl(k), el('span', 'p', o), el('span', 'meta', `${entries.length} ${arr ? 'élément' : 'clé'}${entries.length > 1 ? 's' : ''} ${c}`))
  det.append(sum)
  const fill = () => {
    if (det.dataset.filled) return; det.dataset.filled = '1'
    const kids = el('div', 'kids')
    entries.forEach(([ck, cv], i) => kids.append(node(arr ? null : ck, cv, [...path, ck], i < entries.length - 1)))
    const close = el('div', 'close', c + (comma ? ',' : ''))
    det.append(kids, close)
  }
  const id = pid(path), want = openState.has(id) ? openState.get(id) : defaultOpen(path, v)
  if (want) { fill(); det.open = true }
  det.addEventListener('toggle', () => { if (det.open) fill(); openState.set(id, det.open) })
  return det
}
function scoped() { return scope.reduce((a, k) => a == null ? a : a[k], last) }
function renderTree() {
  const t = $('#tree'), y = t.scrollTop, v = scoped()
  t.replaceChildren(v === undefined ? el('p', 'empty', 'Rien à afficher.') : node(null, v, scope, false))
  t.scrollTop = y
  if ($('#find').value.trim()) search(false)
}
function renderChips() {
  if (!last) return
  const items = [['Tout', []], ['summary', ['summary']], ['local_analysis', ['local_analysis']]]
  if (last.sources) for (const n of Object.keys(last.sources)) items.push([n, ['sources', n], last.sources[n] && !last.sources[n].ok && !last.sources[n].skipped])
  const wrap = $('#chips'); wrap.replaceChildren()
  for (const [label, path, ko] of items) {
    const b = el('button', ko ? 'ko' : '', label); b.type = 'button'
    b.setAttribute('aria-pressed', String(pid(path) === pid(scope)))
    b.addEventListener('click', () => { scope = path; renderChips(); renderTree(); $('#tree').scrollTop = 0 })
    wrap.append(b)
  }
}
function show(obj) {
  last = obj
  if (scope.length && scoped() === undefined) scope = []
  renderChips(); renderTree()
}
function setAll(open) {
  // ouvre / ferme tout le sous-arbre affiché (limité pour rester fluide)
  const walk = (v, path, depth) => {
    if (!v || typeof v !== 'object' || depth > 12) return
    openState.set(pid(path), open)
    for (const [k, x] of Object.entries(v)) walk(x, [...path, Array.isArray(v) ? +k : k], depth + 1)
  }
  walk(scoped(), scope, 0); if (!open) openState.set(pid(scope), true)
  renderTree()
}

/* recherche : sur les données, puis ouverture des ancêtres et surlignage */
function search(jump = true) {
  const q = $('#find').value.trim().toLowerCase()
  document.querySelectorAll('#tree .hit, #tree .cur').forEach(e => e.classList.remove('hit', 'cur'))
  matches = []; cur = -1
  if (!q) { $('#hits').textContent = ''; return }
  const found = []
  const walk = (v, path, k) => {
    if (found.length >= 300) return
    const keyHit = k !== null && String(k).toLowerCase().includes(q)
    if (v && typeof v === 'object') {
      if (keyHit) found.push(path)
      for (const [ck, cv] of Object.entries(v)) walk(cv, [...path, Array.isArray(v) ? +ck : ck], Array.isArray(v) ? null : ck)
    } else if (keyHit || String(v).toLowerCase().includes(q)) found.push(path)
  }
  walk(scoped(), scope, null)
  let changed = false
  for (const p of found) for (let i = scope.length; i < p.length; i++) {
    const id = pid(p.slice(0, i)); if (openState.get(id) !== true) { openState.set(id, true); changed = true }
  }
  if (changed) { const t = $('#tree'), y = t.scrollTop; t.replaceChildren(node(null, scoped(), scope, false)); t.scrollTop = y }
  for (const p of found) { const e = document.querySelector(`#tree [data-path="${CSS.escape(pid(p))}"]`); if (e) { e.classList.add('hit'); matches.push(e) } }
  $('#hits').textContent = found.length ? `${found.length >= 300 ? '300+' : found.length} résultat${found.length > 1 ? 's' : ''}` : 'aucun résultat'
  if (jump && matches.length) next()
}
function next(dir = 1) {
  if (!matches.length) return
  if (matches[cur]) matches[cur].classList.remove('cur')
  cur = (cur + dir + matches.length) % matches.length
  matches[cur].classList.add('cur'); matches[cur].scrollIntoView({ block: 'center' })
  $('#hits').textContent = `${cur + 1} / ${matches.length}`
}

/* ================= Proxy serveur (/api/ip), avec repli navigateur ================= */
async function viaProxy(ip) {
  const tok = $('#tok').value.trim(), c = new AbortController(), t = setTimeout(() => c.abort(), 30000)
  try {
    const r = await fetch(`/api/ip?ip=${encodeURIComponent(ip)}${$('#nc').checked ? '&nocache=1' : ''}`, { signal: c.signal, headers: tok ? { 'x-access-token': tok } : {} })
    const ct = r.headers.get('content-type') || ''
    if (!ct.includes('json')) return { available: false, reason: 'proxy absent (HTTP ' + r.status + ')' }
    const data = await r.json()
    if (r.status === 401) return { available: true, auth: false, data }
    if (r.status === 429) return { available: false, reason: 'limite de requêtes du proxy atteinte' }
    if (!r.ok || !data.sources) return { available: false, reason: data.error || 'HTTP ' + r.status }
    return { available: true, data }
  } catch (e) {
    return { available: false, reason: e.name === 'AbortError' ? 'proxy trop lent' : 'proxy injoignable' }
  } finally { clearTimeout(t) }
}
async function resolveHost(h) {
  const out = {}
  for (const t of ['A', 'AAAA']) {
    const r = await get(`https://dns.google/resolve?name=${encodeURIComponent(h)}&type=${t}`)
    out[t] = r.data && Array.isArray(r.data.Answer) ? r.data.Answer.filter(x => x.type === (t === 'A' ? 1 : 28)).map(x => x.data) : []
  }
  return out
}

/* ================= Déroulé d'une analyse ================= */
function setTab(t) {
  $('#ws').dataset.tab = t
  for (const b of document.querySelectorAll('#tabs [role=tab]')) b.setAttribute('aria-selected', String(b.id === 'tab-' + t))
}
function openWorkspace() {
  document.body.classList.add('has-result')
  $('#intro').hidden = true; $('#ws').hidden = false; $('#tabs').hidden = false
}
function fail(msg, extra) {
  openWorkspace(); setTab('side')
  $('#hero').innerHTML = `<div class="ip">Entrée non reconnue</div><div class="where">${esc(msg)}</div>`
  $('#sum').innerHTML = ''; $('#srcs').innerHTML = ''; $('#srccount').textContent = ''
  scope = []; show({ error: msg, ...extra }); $('#mode').textContent = msg
}

let runId = 0
async function run(raw) {
  raw = raw.trim().replace(/^\[|\]$/g, '').replace(/^https?:\/\//i, '').replace(/[/?#].*$/, '').slice(0, 253)
  if (!raw) return
  const id = ++runId
  $('#go').disabled = true; $('#mode').textContent = 'Analyse en cours…'
  const t0 = new Date(); let resolved = null, ip = raw, a = analyse(raw)
  try {
    if (!a && /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(raw)) { resolved = await resolveHost(raw); ip = resolved.A[0] || resolved.AAAA[0]; a = ip ? analyse(ip) : null }
    if (id !== runId) return
    if (!a) return fail('Ni une IPv4, ni une IPv6, ni un domaine résolvable.', { input: raw })

    openWorkspace(); scope = []; openState = new Map(); $('#find').value = ''
    const result = { query: { input: raw, ip: a.canonical, resolved_from_domain: resolved || undefined, generated_at: t0.toISOString() }, summary: null, local_analysis: a, sources: {} }
    listSrc(SOURCES.map(([n]) => n)); renderSide(null, a); show(result)

    if (!a.is_public) {
      SOURCES.forEach(([n]) => { result.sources[n] = { ok: true, skipped: 'adresse non publique' }; setSrc(n, 'skip', 'ignorée') })
      result.summary = { ip: a.canonical, version: 'IPv' + a.version, public: false, note: 'Adresse privée ou réservée : aucune donnée publique disponible.', ranges: a.special_ranges.map(r => r.label) }
      renderSide(null, a); countSrc(result.sources); show(result)
      $('#mode').textContent = 'Adresse non routable : aucune source interrogée.'
      return
    }
    $('#mode').textContent = 'Interrogation du proxy serveur…'
    const px = await viaProxy(a.canonical)
    if (id !== runId) return
    if (px.available && px.auth === false) {
      result.error = "Jeton d'accès requis ou invalide : renseigne-le dans « Réglages »."
      $('#mode').textContent = result.error; toggleOpts(true); $('#tok').focus(); show(result); return
    }
    if (px.available) {
      const d = px.data
      result.mode = 'proxy'; result.proxy = { cache: d.cache, server_duration_ms: d.duration_ms, region: d.proxy_region, generated_at: d.generated_at }
      result.sources = d.sources; listSrc(Object.keys(d.sources)); Object.entries(d.sources).forEach(([n, r]) => markSrc(n, r))
      $('#mode').textContent = `Mode proxy · ${Object.keys(d.sources).length} sources · ${d.cache && d.cache.hit ? 'depuis le cache (' + Math.round(d.cache.age_s / 60) + ' min)' : 'requêtes fraîches, ' + d.duration_ms + ' ms'}`
      result.summary = summarise(result.sources, a)
    } else {
      result.mode = 'browser'; result.proxy_unavailable = px.reason
      $('#mode').textContent = `Mode navigateur (${px.reason}) · sources sans clé uniquement`
      await Promise.all(SOURCES.map(async ([n, , fn]) => {
        const r = await fn(a.canonical, a); if (id !== runId) return
        result.sources[n] = r; markSrc(n, r)
        result.summary = summarise(result.sources, a); renderSide(result.summary, a)
      }))
      if (id !== runId) return
    }
    result.query.duration_ms = Date.now() - t0
    renderSide(result.summary, a); countSrc(result.sources); show(result)
    try { localStorage.setItem('ipcheck:last', raw) } catch {}
    // statut de chaque appel, pour la page « Sources » (sans les données)
    try {
      const st = {}
      for (const [n, r] of Object.entries(result.sources)) st[n] = { ok: !!r.ok, skipped: r.skipped ? true : undefined, http_status: r.http_status, ms: r.ms, error: r.error }
      sessionStorage.setItem('ipcheck:lastrun', JSON.stringify({ ip: a.canonical, at: new Date().toISOString(), mode: result.mode, cache: !!(result.proxy && result.proxy.cache && result.proxy.cache.hit), sources: st }))
    } catch {}
    history.replaceState(null, '', '#' + encodeURIComponent(raw))
  } finally { if (id === runId) $('#go').disabled = false }
}

/* ================= Événements ================= */
function toggleOpts(force) {
  const open = force ?? $('#opts').hidden
  $('#opts').hidden = !open; $('#opt').setAttribute('aria-expanded', String(open))
}
$('#f').addEventListener('submit', e => { e.preventDefault(); run($('#q').value) })
document.querySelectorAll('[data-ex]').forEach(b => b.addEventListener('click', () => { $('#q').value = b.dataset.ex; run(b.dataset.ex) }))
$('#opt').addEventListener('click', () => toggleOpts())
$('#me').addEventListener('click', async () => {
  const r = await get('https://api64.ipify.org?format=json')
  if (r.ok && r.data && typeof r.data.ip === 'string') { $('#q').value = r.data.ip; run(r.data.ip) }
  else $('#mode').textContent = 'Impossible de récupérer ton IP.'
})
for (const b of document.querySelectorAll('#tabs [role=tab]')) b.addEventListener('click', () => setTab(b.id.replace('tab-', '')))
$('#exp').addEventListener('click', () => setAll(true))
$('#col').addEventListener('click', () => setAll(false))
let ft; $('#find').addEventListener('input', () => { clearTimeout(ft); ft = setTimeout(() => search(true), 180) })
$('#find').addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); next(e.shiftKey ? -1 : 1) } })
const flash = (b, txt) => { const o = b.dataset.label || (b.dataset.label = b.textContent); b.textContent = txt; setTimeout(() => b.textContent = o, 1400) }
$('#cp').addEventListener('click', async () => {
  try { await navigator.clipboard.writeText(JSON.stringify(scoped(), null, 2)); flash($('#cp'), 'Copié ✓') } catch { flash($('#cp'), 'Échec') }
})
$('#dl').addEventListener('click', () => {
  if (!last) return
  const a = document.createElement('a')
  a.href = URL.createObjectURL(new Blob([JSON.stringify(last, null, 2)], { type: 'application/json' }))
  a.download = `ip-${String(last.query && last.query.ip || 'resultat').replace(/[^0-9a-f.]/gi, '_')}.json`
  a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000)
})
// raccourci : "/" pour aller au champ de recherche du JSON, Ctrl+K pour la saisie d'IP
addEventListener('keydown', e => {
  if (e.key === '/' && !/INPUT|TEXTAREA/.test(document.activeElement.tagName) && !$('#ws').hidden) { e.preventDefault(); setTab('viewer'); $('#find').focus() }
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); $('#q').focus(); $('#q').select() }
})
// hauteur de la barre (pour le collant des onglets sur mobile)
new ResizeObserver(() => document.documentElement.style.setProperty('--barh', $('.bar').offsetHeight + 'px')).observe($('.bar'))

let init = ''; try { init = decodeURIComponent(location.hash.slice(1)).slice(0, 253) } catch {}
let saved = ''; try { saved = localStorage.getItem('ipcheck:last') || '' } catch {}
// jeton gardé le temps de l'onglet seulement
try { $('#tok').value = sessionStorage.getItem('ipcheck:tok') || '' } catch {}
$('#tok').addEventListener('change', () => { try { sessionStorage.setItem('ipcheck:tok', $('#tok').value.trim()) } catch {} })
if (init) { $('#q').value = init; run(init) } else $('#q').value = saved

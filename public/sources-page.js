import { GROUPS, SOURCES } from './sources-data.js'

const $ = s => document.querySelector(s)
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e }

// dernier appel de la session (enregistré par la page d'analyse)
let last = null
try { last = JSON.parse(sessionStorage.getItem('ipcheck:lastrun') || 'null') } catch {}
const status = name => last && last.sources && last.sources[name]

// appel avec les {variables} mises en évidence
function callEl(text) {
  const c = el('code', 'call')
  for (const part of text.split(/(\{[^}]+\})/)) c.append(part.startsWith('{') ? el('span', 'var', part) : document.createTextNode(part))
  return c
}

function statusEl(r) {
  if (!r) return null
  if (r.skipped) return el('span', 'j6n-badge', 'ignorée')
  if (r.ok) return el('span', 'j6n-badge j6n-badge--success', r.http_status === 404 ? 'rien de connu' : (r.ms != null ? `${r.ms} ms` : 'ok'))
  return el('span', 'j6n-badge j6n-badge--danger', r.error || `HTTP ${r.http_status}`)
}

function card(s) {
  const c = el('article', 'card j6n-card src-card'); c.id = 'src-' + s.name.replace(/[^a-z0-9]+/gi, '-').toLowerCase()
  const h = el('h3'); h.append(el('span', 'nm', s.name))
  for (const m of s.modes) h.append(el('span', m === 'proxy' ? 'j6n-badge j6n-badge--pine' : 'j6n-badge', m))
  const st = statusEl(status(s.name)); if (st) h.append(st)
  c.append(h)
  const dl = el('dl')
  const row = (k, v) => { dl.append(el('dt', '', k)); const dd = el('dd'); typeof v === 'string' ? dd.textContent = v : dd.append(v); dl.append(dd) }
  const calls = el('div', 'calls'); s.calls.forEach(x => calls.append(callEl(x)))
  row(s.calls.length > 1 ? 'Appels' : 'Appel', calls)
  row('Récupère', s.gets)
  row('Clé', s.key || 'aucune')
  row('Quota', s.quota)
  if (s.note) row('À noter', s.note)
  const a = el('a', '', 'documentation'); a.href = s.doc; a.target = '_blank'; a.rel = 'noopener noreferrer'
  row('Doc', a)
  c.append(dl)
  return c
}

// navigation par catégorie + liste
const nav = $('#groups'), list = $('#list')
for (const [id, label] of GROUPS) {
  const items = SOURCES.filter(s => s.group === id)
  const a = el('a', 'j6n-btn j6n-btn--secondary j6n-btn--sm', `${label} (${items.length})`); a.href = '#g-' + id; nav.append(a)
  const sec = el('section', 'group'); sec.id = 'g-' + id
  sec.append(el('h2', '', label))
  const grid = el('div', 'src-grid'); items.forEach(s => grid.append(card(s)))
  sec.append(grid); list.append(sec)
}

// encart « dernière analyse »
if (last && last.ip) {
  const box = $('#lastrun'); box.hidden = false
  const v = Object.values(last.sources || {})
  const ok = v.filter(r => r.ok && !r.skipped).length, ko = v.filter(r => !r.ok && !r.skipped).length, sk = v.filter(r => r.skipped).length
  box.append(el('h2', '', 'Ta dernière analyse'))
  const p = el('p')
  const when = new Date(last.at); const t = Number.isNaN(when.getTime()) ? '' : when.toLocaleString('fr-FR', { dateStyle: 'short', timeStyle: 'short' })
  p.append(el('code', 'call', last.ip), document.createTextNode(` · ${t} · mode ${last.mode === 'proxy' ? 'proxy' : 'navigateur'}${last.cache ? ' (depuis le cache)' : ''} · ${ok} ok${ko ? `, ${ko} en échec` : ''}${sk ? `, ${sk} ignorée(s)` : ''}`))
  box.append(p, el('p', 'empty', 'Le résultat de chaque appel est indiqué sur sa fiche ci-dessous.'))
}

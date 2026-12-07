/* Page d'analyse : déroulé d'une analyse et branchement de l'interface. */
import { BROWSER_SOURCES, fetchOwnIp, resolveDomain } from './browser-sources.js'
import { $, $$ } from './dom.js'
import { analyse } from './ip-utils.js'
import { JsonViewer } from './json-viewer.js'
import { queryProxy } from './proxy.js'
import { renderInputError, renderReport } from './report.js'
import { clearSources, listSources, showSourceResult, showSourceTotals } from './source-list.js'
import { loadLastInput, loadToken, saveLastInput, saveLastRun, saveToken } from './storage.js'
import { privateSummary, summarise } from './summary.js'

const MAX_INPUT_LENGTH = 253 // longueur maximale d'un nom de domaine
const DOMAIN_PATTERN = /^[a-z0-9.-]+\.[a-z]{2,}$/i
const SEARCH_DELAY_MS = 180
const FLASH_MS = 1_400

const lookupInput = $('#lookup-input')
const submitButton = $('#lookup-submit')
const statusLine = $('#status')
const settings = $('#settings')
const settingsToggle = $('#settings-toggle')
const tokenInput = $('#access-token')
const bypassCache = $('#bypass-cache')
const workspace = $('#workspace')
const searchInput = $('#viewer-search')

const viewer = new JsonViewer(
  { tree: $('#tree'), scopes: $('#viewer-scopes'), search: searchInput, hits: $('#viewer-hits') },
  resultScopes,
)

/* ---------- Déroulé d'une analyse ---------- */

let latestRun = 0

async function analyseInput(rawInput) {
  const query = normalizeInput(rawInput)
  if (!query) return
  // une nouvelle analyse rend la précédente caduque : ses réponses tardives sont ignorées
  const runId = ++latestRun
  const isStale = () => runId !== latestRun
  submitButton.disabled = true
  setStatus('Analyse en cours…')
  try {
    await runAnalysis(query, isStale)
  } finally {
    if (!isStale()) submitButton.disabled = false
  }
}

async function runAnalysis(query, isStale) {
  const startedAt = new Date()
  const { address, resolved } = await resolveQuery(query)
  if (isStale()) return
  if (!address) return showInputError('Ni une IPv4, ni une IPv6, ni un domaine résolvable.', query)

  const result = {
    query: { input: query, ip: address.canonical, resolved_from_domain: resolved || undefined, generated_at: startedAt.toISOString() },
    summary: null,
    local_analysis: address,
    sources: {},
  }
  openWorkspace()
  viewer.reset()
  listSources(Object.keys(BROWSER_SOURCES))
  renderReport(null, address)
  viewer.show(result)

  if (!address.is_public) return showPrivateAddress(result, address)

  setStatus('Interrogation du proxy serveur…')
  const proxy = await queryProxy(address.canonical, { token: tokenInput.value.trim(), bypassCache: bypassCache.checked })
  if (isStale()) return
  if (proxy.status === 'unauthorized') return askForToken(result)
  if (proxy.status === 'ok') applyProxyResult(result, proxy.data, address)
  else await queryFromBrowser(result, address, proxy.reason, isStale)
  if (isStale()) return

  result.query.duration_ms = Date.now() - startedAt
  renderReport(result.summary, address)
  showSourceTotals(result.sources)
  viewer.show(result)
  remember(query, result, address)
}

/** Accepte aussi une URL ou une IPv6 entre crochets : seul l'hôte est gardé. */
const normalizeInput = raw => raw.trim()
  .replace(/^https?:\/\//i, '')
  .replace(/[/?#].*$/, '')
  .replace(/^\[|\]$/g, '')
  .slice(0, MAX_INPUT_LENGTH)

/** L'adresse à analyser : la saisie elle-même, ou la première adresse du domaine saisi. */
async function resolveQuery(query) {
  const address = analyse(query)
  if (address || !DOMAIN_PATTERN.test(query)) return { address, resolved: null }
  const resolved = await resolveDomain(query)
  const ip = resolved.A[0] || resolved.AAAA[0]
  return { address: ip ? analyse(ip) : null, resolved }
}

function showPrivateAddress(result, address) {
  for (const name of Object.keys(BROWSER_SOURCES)) {
    result.sources[name] = { ok: true, skipped: 'adresse non publique' }
    showSourceResult(name, result.sources[name])
  }
  result.summary = privateSummary(address)
  showSourceTotals(result.sources)
  viewer.show(result)
  setStatus('Adresse non routable : aucune source interrogée.')
}

function askForToken(result) {
  result.error = "Jeton d'accès requis ou invalide : renseigne-le dans « Réglages »."
  setStatus(result.error)
  toggleSettings(true)
  tokenInput.focus()
  viewer.show(result)
}

function applyProxyResult(result, data, address) {
  result.mode = 'proxy'
  result.proxy = { cache: data.cache, server_duration_ms: data.duration_ms, region: data.proxy_region, generated_at: data.generated_at }
  result.sources = data.sources
  listSources(Object.keys(data.sources))
  for (const [name, source] of Object.entries(data.sources)) showSourceResult(name, source)
  result.summary = summarise(result.sources, address)
  const origin = data.cache?.hit
    ? `depuis le cache (${Math.round(data.cache.age_s / 60)} min)`
    : `requêtes fraîches, ${data.duration_ms} ms`
  setStatus(`Mode proxy · ${Object.keys(data.sources).length} sources · ${origin}`)
}

/** Repli sans proxy : les sources gratuites sont appelées d'ici, la fiche se complète au fil des réponses. */
async function queryFromBrowser(result, address, reason, isStale) {
  result.mode = 'browser'
  result.proxy_unavailable = reason
  setStatus(`Mode navigateur (${reason}) · sources sans clé uniquement`)
  const context = { ip: address.canonical, version: address.version, reversePointer: address.reverse_pointer }
  await Promise.all(Object.entries(BROWSER_SOURCES).map(async ([name, query]) => {
    const source = await query(context)
    if (isStale()) return
    result.sources[name] = source
    showSourceResult(name, source)
    result.summary = summarise(result.sources, address)
    renderReport(result.summary, address)
  }))
}

/** Garde la saisie, l'adresse dans l'URL et le statut des appels (sans les données) pour la page Sources. */
function remember(query, result, address) {
  saveLastInput(query)
  saveLastRun({
    ip: address.canonical,
    at: new Date().toISOString(),
    mode: result.mode,
    cache: Boolean(result.proxy?.cache?.hit),
    sources: Object.fromEntries(Object.entries(result.sources).map(([name, source]) => [name, {
      ok: Boolean(source.ok),
      skipped: source.skipped ? true : undefined,
      http_status: source.http_status,
      ms: source.ms,
      error: source.error,
    }])),
  })
  history.replaceState(null, '', `#${encodeURIComponent(query)}`)
}

/** Parties du résultat proposées dans l'explorateur ; une source en échec est signalée. */
function resultScopes(result) {
  const sources = Object.entries(result.sources || {})
    .map(([name, source]) => [name, ['sources', name], Boolean(source && !source.ok && !source.skipped)])
  return [['Tout', []], ['summary', ['summary']], ['local_analysis', ['local_analysis']], ...sources]
}

/* ---------- Interface ---------- */

const setStatus = text => { statusLine.textContent = text }

function openWorkspace() {
  document.body.classList.add('has-result')
  $('#intro').hidden = true
  $('#tabs').hidden = false
  workspace.hidden = false
}

function showInputError(message, input) {
  openWorkspace()
  showPanel('report')
  renderInputError(message)
  clearSources()
  viewer.reset()
  viewer.show({ error: message, input })
  setStatus(message)
}

/** Sur mobile, un seul panneau à la fois : la fiche ou le JSON. */
function showPanel(panel) {
  workspace.dataset.panel = panel
  for (const tab of $$('#tabs [role=tab]')) tab.setAttribute('aria-selected', String(tab.dataset.panel === panel))
}

function toggleSettings(open = settings.hidden) {
  settings.hidden = !open
  settingsToggle.setAttribute('aria-expanded', String(open))
}

/** Remplace brièvement le libellé d'un bouton. */
function flash(button, text) {
  button.dataset.label ??= button.textContent
  button.textContent = text
  setTimeout(() => { button.textContent = button.dataset.label }, FLASH_MS)
}

function downloadJson(data) {
  const link = document.createElement('a')
  link.href = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }))
  link.download = `ip-${String(data.query?.ip || 'resultat').replace(/[^0-9a-f.]/gi, '_')}.json`
  link.click()
  setTimeout(() => URL.revokeObjectURL(link.href), 1_000)
}

/* ---------- Événements ---------- */

$('#lookup-form').addEventListener('submit', event => {
  event.preventDefault()
  analyseInput(lookupInput.value)
})

for (const button of $$('[data-example]')) {
  button.addEventListener('click', () => {
    lookupInput.value = button.dataset.example
    analyseInput(button.dataset.example)
  })
}

$('#my-ip').addEventListener('click', async () => {
  const ip = await fetchOwnIp()
  if (!ip) return setStatus('Impossible de récupérer ton IP.')
  lookupInput.value = ip
  analyseInput(ip)
})

settingsToggle.addEventListener('click', () => toggleSettings())
tokenInput.addEventListener('change', () => saveToken(tokenInput.value.trim()))

for (const tab of $$('#tabs [role=tab]')) tab.addEventListener('click', () => showPanel(tab.dataset.panel))

$('#expand-all').addEventListener('click', () => viewer.expandAll())
$('#collapse-all').addEventListener('click', () => viewer.collapseAll())

let searchTimer
searchInput.addEventListener('input', () => {
  clearTimeout(searchTimer)
  searchTimer = setTimeout(() => viewer.search(), SEARCH_DELAY_MS)
})
searchInput.addEventListener('keydown', event => {
  if (event.key !== 'Enter') return
  event.preventDefault()
  viewer.next(event.shiftKey ? -1 : 1)
})

$('#copy-json').addEventListener('click', async event => {
  const button = event.currentTarget
  try {
    await navigator.clipboard.writeText(JSON.stringify(viewer.visible, null, 2))
    flash(button, 'Copié ✓')
  } catch {
    flash(button, 'Échec')
  }
})

$('#download-json').addEventListener('click', () => {
  if (viewer.data) downloadJson(viewer.data)
})

// « / » : recherche dans le JSON ; Ctrl+K (⌘K) : saisie d'une adresse
addEventListener('keydown', event => {
  const isTyping = /^(INPUT|TEXTAREA)$/.test(document.activeElement?.tagName)
  if (event.key === '/' && !isTyping && !workspace.hidden) {
    event.preventDefault()
    showPanel('viewer')
    searchInput.focus()
  }
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
    event.preventDefault()
    lookupInput.focus()
    lookupInput.select()
  }
})

// hauteur de la barre du haut, pour coller les onglets juste dessous sur mobile
const topbar = $('.topbar')
new ResizeObserver(() => document.documentElement.style.setProperty('--topbar-height', `${topbar.offsetHeight}px`)).observe(topbar)

/* ---------- Démarrage ---------- */

function inputFromUrl() {
  try {
    return decodeURIComponent(location.hash.slice(1)).slice(0, MAX_INPUT_LENGTH)
  } catch {
    return ''
  }
}

tokenInput.value = loadToken()
const initialInput = inputFromUrl()
if (initialInput) {
  lookupInput.value = initialInput
  analyseInput(initialInput)
} else {
  lookupInput.value = loadLastInput()
}

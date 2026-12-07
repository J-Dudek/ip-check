/* Fiche de synthèse (colonne de gauche) : en-tête de l'adresse puis cartes thématiques. */
import { $, $$, html } from './dom.js'

/** Seuils des jauges de risque, sur 100 : « attention » puis « mauvais ». */
const METERS = [
  { label: 'AbuseIPDB', field: 'abuseipdb_score', warnAt: 25, badAt: 75 },
  { label: 'proxycheck', field: 'proxycheck_risk', warnAt: 33, badAt: 66 },
  { label: 'Fraude IPQS', field: 'ipqs_fraud_score', warnAt: 50, badAt: 85 },
]

const isNumber = value => typeof value === 'number' && Number.isFinite(value)
const isEmpty = value => value === undefined || value === null || value === '' || (Array.isArray(value) && !value.length)
const yesNo = value => (value === true ? 'oui' : value === false ? 'non' : value)
/** Indicateur dont le « oui » est mauvais signe. */
const alarmTone = value => (value === true ? 'bad' : value === false ? 'ok' : '')
/** Nombre dont toute valeur positive est mauvais signe. */
const countTone = value => (isNumber(value) ? (value > 0 ? 'bad' : 'ok') : '')

/** Drapeau emoji d'un code pays ISO à deux lettres. */
const countryFlag = code =>
  /^[A-Z]{2}$/.test(code || '') ? String.fromCodePoint(...[...code].map(letter => 0x1f1a5 + letter.charCodeAt(0))) : ''

const badgeClass = tone => (tone ? `j6n-badge j6n-badge--${tone}` : 'j6n-badge')
const badge = (label, tone) => html`<span class="${badgeClass(tone)}">${label}</span>`
const externalLink = (href, label, className) =>
  html`<a class="${className}" href="${href}" target="_blank" rel="noopener noreferrer">${label}</a>`

/** Carte titrée, omise si elle n'a aucun contenu. */
function card(title, ...content) {
  const body = html`${content}`
  return String(body) ? html`<section class="card j6n-card"><h2>${title}</h2>${body}</section>` : ''
}

/** Liste de définitions [terme, valeur, ton] ; les lignes sans valeur sont omises. */
function definitions(rows) {
  const filled = rows.filter(([, value]) => !isEmpty(value))
  if (!filled.length) return ''
  return html`<dl>${filled.map(([term, value, tone]) => html`
    <dt>${term}</dt>
    <dd class="${tone || false}">${Array.isArray(value) ? value.join(', ') : value}</dd>`)}
  </dl>`
}

export function renderReport(summary, address) {
  renderHero(summary, address)
  const cards = summary && address.is_public
    ? [locationCard(summary), networkCard(summary), reputationCard(summary), exposureCard(summary)]
    : []
  $('#report-cards').innerHTML = html`${cards}${addressCard(address)}`
  // largeur des jauges via le CSSOM : les attributs style en ligne sont bloqués par la CSP
  for (const bar of $$('#report-cards [data-width]')) bar.style.setProperty('--j6n-value', `${bar.dataset.width}%`)
}

export function renderInputError(message) {
  $('#hero').innerHTML = html`<div class="hero__ip">Entrée non reconnue</div><div class="hero__place">${message}</div>`
  $('#report-cards').innerHTML = ''
}

function renderHero(summary, address) {
  const place = [...new Set([summary?.city, summary?.region, summary?.country].filter(Boolean))].join(', ')
  const fallback = address.is_public ? 'Localisation inconnue' : address.special_ranges.map(range => range.label).join(', ')
  const network = summary?.asn ? ` · ${[summary.asn, summary.as_holder].filter(Boolean).join(' ')}` : ''
  $('#hero').innerHTML = html`
    <div class="hero__ip">${address.canonical}</div>
    <div class="hero__place">${countryFlag(summary?.country_code)} ${place || fallback}${network}</div>
    <div class="hero__badges">${heroBadges(summary, address).map(({ label, tone }) => badge(label, tone))}</div>`
}

function heroBadges(summary, address) {
  const threat = summary?.threat || {}
  const reports = threat.abuseipdb_reports
  return [
    { label: `IPv${address.version}` },
    address.is_public ? { label: 'Publique', tone: 'success' } : { label: 'Non routable', tone: 'warning' },
    threat.hosting_datacenter && { label: 'Datacenter', tone: 'warning' },
    threat.vpn && { label: 'VPN', tone: 'danger' },
    threat.proxy && { label: 'Proxy', tone: 'danger' },
    threat.tor_exit && { label: 'Tor', tone: 'danger' },
    summary?.mobile && { label: 'Mobile' },
    summary?.blacklisted?.length && { label: 'Liste noire', tone: 'danger' },
    isNumber(reports) && reports > 0 && { label: `${reports} signalement(s)`, tone: 'danger' },
  ].filter(Boolean)
}

function locationCard(summary) {
  const { country, country_code, latitude, longitude } = summary
  return card('Localisation', definitions([
    ['Pays', country && (country_code ? `${country} (${country_code})` : country)],
    ['Région', summary.region],
    ['Ville', summary.city],
    ['Code postal', summary.postal],
    ['Coordonnées', isNumber(latitude) && isNumber(longitude) ? mapLink(latitude, longitude) : undefined],
    ['Fuseau', summary.timezone],
  ]))
}

const mapLink = (latitude, longitude) => externalLink(
  `https://www.openstreetmap.org/?mlat=${latitude}&mlon=${longitude}#map=11/${latitude}/${longitude}`,
  `${latitude}, ${longitude}`,
)

function networkCard(summary) {
  const { asn, as_holder } = summary
  return card('Réseau', definitions([
    ['FAI', summary.isp],
    ['Organisation', summary.organisation],
    ['ASN', asn && (as_holder ? `${asn} — ${as_holder}` : asn)],
    ['Préfixe annoncé', summary.announced_prefix],
    ['Plage', summary.provider_range],
    ['Réseau RIR', summary.rir_network],
    ['Pays RIR', summary.rir_country],
    ['Usage', summary.usage_type],
    ['Reverse DNS', summary.ptr],
    ['Abuse', summary.abuse_contacts],
  ]))
}

function reputationCard(summary) {
  const threat = summary.threat || {}
  const meters = METERS.map(({ label, field, warnAt, badAt }) => meter(label, threat[field], warnAt, badAt)).filter(Boolean)
  return card('Réputation',
    meters.length ? html`<div class="meters">${meters}</div>` : '',
    definitions([
      ['Sortie Tor', yesNo(threat.tor_exit), alarmTone(threat.tor_exit)],
      ['VPN', yesNo(threat.vpn), alarmTone(threat.vpn)],
      ['Proxy', yesNo(threat.proxy), alarmTone(threat.proxy)],
      ['Datacenter', yesNo(threat.hosting_datacenter), threat.hosting_datacenter ? 'warn' : ''],
      ['Mobile', yesNo(summary.mobile)],
      ['Signalements 90 j', threat.abuseipdb_reports, countTone(threat.abuseipdb_reports)],
      ['GreyNoise', threat.greynoise, /malicious/.test(threat.greynoise || '') ? 'bad' : ''],
      ['Scanne Internet', yesNo(threat.greynoise_noise), threat.greynoise_noise ? 'warn' : ''],
      ['VirusTotal', ...virusTotalVerdict(threat)],
      ['Réputation VT', threat.virustotal_reputation, threat.virustotal_reputation < 0 ? 'bad' : ''],
      ['Listes noires', ...blacklistVerdict(summary.blacklisted)],
    ]))
}

function meter(label, value, warnAt, badAt) {
  if (!isNumber(value)) return ''
  const tone = value >= badAt ? 'bad' : value >= warnAt ? 'warn' : false
  return html`
    <div class="meter">
      <span>${label}</span>
      <div class="j6n-progress" role="progressbar" aria-label="${label}" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${value}">
        <span class="j6n-progress__bar ${tone}" data-width="${Math.max(2, Math.min(100, value))}"></span>
      </div>
      <b>${value}</b>
    </div>`
}

function virusTotalVerdict(threat) {
  const malicious = threat.virustotal_malicious
  if (!isNumber(malicious)) return [undefined]
  const suspicious = threat.virustotal_suspicious || 0
  return [`${malicious} malveillant · ${suspicious} suspect`, countTone(malicious + suspicious)]
}

function blacklistVerdict(lists) {
  if (!lists) return [undefined]
  return lists.length ? [lists.join(', '), 'bad'] : ['aucune', 'ok']
}

function exposureCard(summary) {
  const { open_ports: ports = [], vulns = [], tags = [] } = summary
  const sections = [
    ports.length && tagGroup('Ports ouverts', ports.map(port => badge(port))),
    vulns.length && tagGroup(`CVE connues (${vulns.length})`, vulns.map(cveBadge)),
    tags.length && tagGroup('Tags Shodan', tags.map(tag => badge(tag))),
  ].filter(Boolean)
  return card('Exposition', sections.length ? sections : html`<p class="muted">Aucun port ni CVE connu pour cette IP.</p>`)
}

const tagGroup = (title, badges) => html`<p class="tag-group__title">${title}</p><div class="tag-group">${badges}</div>`

const cveBadge = id => /^CVE-\d{4}-\d{3,}$/.test(id)
  ? externalLink(`https://nvd.nist.gov/vuln/detail/${id}`, id, badgeClass('danger'))
  : badge(id, 'danger')

function addressCard(address) {
  return card('Adresse', definitions([
    ['Forme courte', address.canonical, 'mono'],
    ['Forme longue', address.expanded, 'mono'],
    ['Entier', address.integer, 'mono'],
    ['Hexadécimal', address.hex, 'mono'],
    ['Binaire', address.binary, 'mono'],
    ['Nom PTR', address.reverse_pointer, 'mono'],
    ['Classe', address.historic_class],
    ['Plages', address.special_ranges.map(range => `${range.label} (${range.cidr})`)],
  ]))
}

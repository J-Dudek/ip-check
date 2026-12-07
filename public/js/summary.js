/* Synthèse de l'analyse : une seule valeur par information, prise dans la première source qui la donne,
   dans l'ordre de fiabilité indiqué pour chaque champ. */

/** Valeur au bout d'un chemin « a.b.0.c », ou undefined. */
const pick = (object, path) => path.split('.').reduce((value, key) => value?.[key], object)

const isFilled = value => value !== undefined && value !== null && value !== ''

/** Première valeur renseignée. */
const first = (...values) => values.find(isFilled)

/** Copie sans les champs vides, ou undefined si rien ne reste. */
function compact(object) {
  const entries = Object.entries(object).filter(([, value]) => isFilled(value))
  return entries.length ? Object.fromEntries(entries) : undefined
}

const nonEmpty = list => (Array.isArray(list) && list.length ? list : undefined)
const yesNo = value => (value === 'yes' ? true : value === 'no' ? false : undefined)

/** Données d'une source qui a répondu, ou un objet vide. */
const dataOf = (sources, name) => {
  const result = sources[name]
  return result?.ok && result.data && typeof result.data === 'object' ? result.data : {}
}

export function summarise(sources, address) {
  const data = name => dataOf(sources, name)
  const ipwho = data('ipwho.is')
  const ipapi = data('ipapi.co')
  const ipApiCom = data('ip-api.com')
  const ipinfo = data('ipinfo.io')
  const rdap = data('rdap')
  const reverseDns = data('reverse_dns')
  const prefix = data('ripestat_prefix')
  const abuseContacts = data('ripestat_abuse')
  const rir = data('ripestat_rir')
  const shodan = data('shodan_internetdb')
  const tor = data('tor_exit')
  const greynoise = data('greynoise')
  const abuseipdb = data('abuseipdb').data || {}
  const proxycheck = data('proxycheck.io')[address.canonical] || {}
  const ipqs = data('ipqualityscore')
  const virustotal = data('virustotal')

  const [ipinfoLatitude, ipinfoLongitude] = ipinfo.loc ? ipinfo.loc.split(',').map(Number) : []
  const asn = first(pick(prefix, 'data.asns.0.asn'), pick(ipwho, 'connection.asn'), ipapi.asn && String(ipapi.asn).replace('AS', ''))
  const dnsblLists = sources.dnsbl?.data

  return compact({
    ip: address.canonical,
    version: `IPv${address.version}`,
    public: address.is_public,
    country: first(ipwho.country, ipapi.country_name, proxycheck.country),
    country_code: first(ipwho.country_code, ipapi.country_code, ipinfo.country),
    region: first(ipwho.region, ipapi.region, ipinfo.region),
    city: first(ipwho.city, ipapi.city, ipinfo.city),
    postal: first(ipwho.postal, ipapi.postal, ipinfo.postal),
    latitude: first(ipwho.latitude, ipapi.latitude, ipinfoLatitude),
    longitude: first(ipwho.longitude, ipapi.longitude, ipinfoLongitude),
    timezone: first(pick(ipwho, 'timezone.id'), ipapi.timezone, ipinfo.timezone),
    isp: first(pick(ipwho, 'connection.isp'), ipApiCom.isp, ipapi.org),
    organisation: first(ipApiCom.org, pick(ipwho, 'connection.org'), ipinfo.org, rdap.name),
    asn: asn ? `AS${asn}` : undefined,
    as_holder: first(pick(prefix, 'data.asns.0.holder'), ipApiCom.asname, ipapi.org),
    announced_prefix: pick(prefix, 'data.resource'),
    provider_range: proxycheck.range,
    rir_network: first(rdap.handle, rdap.name),
    rir_country: pick(rir, 'data.located_resources.0.location'),
    abuse_contacts: pick(abuseContacts, 'data.abuse_contacts'),
    ptr: first(nonEmpty(reverseDns.ptr), ipinfo.hostname, ipApiCom.reverse, nonEmpty(shodan.hostnames)),
    usage_type: abuseipdb.usageType,
    mobile: first(ipApiCom.mobile, ipqs.mobile),
    open_ports: shodan.ports,
    vulns: shodan.vulns,
    tags: shodan.tags,
    blacklisted: Array.isArray(dnsblLists) ? dnsblLists.filter(entry => entry.listed).map(entry => entry.list) : undefined,
    threat: compact({
      tor_exit: first(tor.is_tor_exit, abuseipdb.isTor, ipqs.tor),
      vpn: first(ipqs.vpn, yesNo(proxycheck.vpn), proxycheck.type === 'VPN' ? true : undefined),
      proxy: first(yesNo(proxycheck.proxy), ipqs.proxy, ipApiCom.proxy),
      hosting_datacenter: ipApiCom.hosting,
      abuseipdb_score: abuseipdb.abuseConfidenceScore,
      abuseipdb_reports: abuseipdb.totalReports,
      proxycheck_risk: proxycheck.risk,
      ipqs_fraud_score: ipqs.fraud_score,
      greynoise: greynoiseVerdict(greynoise),
      greynoise_noise: greynoise.noise,
      greynoise_riot: greynoise.riot,
      virustotal_malicious: pick(virustotal, 'last_analysis_stats.malicious'),
      virustotal_suspicious: pick(virustotal, 'last_analysis_stats.suspicious'),
      virustotal_reputation: virustotal.reputation,
    }),
  })
}

/** Synthèse d'une adresse privée ou réservée : aucune source n'est interrogée. */
export const privateSummary = address => ({
  ip: address.canonical,
  version: `IPv${address.version}`,
  public: false,
  note: 'Adresse privée ou réservée : aucune donnée publique disponible.',
  ranges: address.special_ranges.map(range => range.label),
})

function greynoiseVerdict({ classification, name }) {
  if (!classification) return undefined
  return name && name !== 'unknown' ? `${classification} (${name})` : classification
}

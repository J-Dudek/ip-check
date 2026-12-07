/* Analyse locale d'une adresse IP, sans aucun appel réseau.
   Le même code valide les entrées dans la page et dans le proxy (src/core.ts). */

/**
 * @typedef {object} SpecialRange
 * @property {string} cidr
 * @property {string} label
 *
 * @typedef {object} IpAnalysis
 * @property {4 | 6} version
 * @property {string} input
 * @property {string} canonical forme courte, unique pour une adresse donnée
 * @property {string} expanded
 * @property {string} integer
 * @property {string} hex
 * @property {string} binary
 * @property {string} reverse_pointer nom PTR, par exemple 4.3.2.1.in-addr.arpa
 * @property {boolean} is_public routable sur Internet
 * @property {SpecialRange[]} special_ranges
 * @property {string} [historic_class] IPv4 uniquement
 */

const SPECIAL_RANGES_V4 = [
  ['0.0.0.0/8', 'Ce réseau (RFC 1122)'],
  ['10.0.0.0/8', 'Privé (RFC 1918)'],
  ['100.64.0.0/10', 'CGNAT partagé (RFC 6598)'],
  ['127.0.0.0/8', 'Loopback'],
  ['169.254.0.0/16', 'Link-local (APIPA)'],
  ['172.16.0.0/12', 'Privé (RFC 1918)'],
  ['192.0.0.0/24', 'IETF Protocol Assignments'],
  ['192.0.2.0/24', 'Documentation TEST-NET-1'],
  ['192.88.99.0/24', 'Relais 6to4 (obsolète)'],
  ['192.168.0.0/16', 'Privé (RFC 1918)'],
  ['198.18.0.0/15', 'Benchmark (RFC 2544)'],
  ['198.51.100.0/24', 'Documentation TEST-NET-2'],
  ['203.0.113.0/24', 'Documentation TEST-NET-3'],
  ['224.0.0.0/4', 'Multicast'],
  ['240.0.0.0/4', 'Réservé (classe E)'],
  ['255.255.255.255/32', 'Broadcast limité'],
]

const SPECIAL_RANGES_V6 = [
  ['::/128', 'Non spécifiée'],
  ['::1/128', 'Loopback'],
  ['::ffff:0:0/96', 'IPv4 mappée'],
  ['64:ff9b::/96', 'NAT64'],
  ['100::/64', 'Discard'],
  ['2001::/32', 'Teredo'],
  ['2001:db8::/32', 'Documentation'],
  ['2002::/16', '6to4'],
  ['fc00::/7', 'Unique Local (ULA)'],
  ['fe80::/10', 'Link-local'],
  ['ff00::/8', 'Multicast'],
]

/** Mécanismes de transition : ils encapsulent une IPv4 et ne rendent pas l'adresse spéciale à eux seuls. */
const IPV6_TRANSITION_RANGES = new Set(['::ffff:0:0/96', '64:ff9b::/96', '2001::/32', '2002::/16'])
const IPV6_GLOBAL_UNICAST = '2000::/3'

/** @returns {bigint | null} */
export function parseIPv4(text) {
  const octets = text.split('.')
  if (octets.length !== 4) return null
  let value = 0n
  for (const octet of octets) {
    if (!/^\d{1,3}$/.test(octet) || Number(octet) > 255) return null
    value = (value << 8n) + BigInt(octet)
  }
  return value
}

/** @returns {bigint | null} */
export function parseIPv6(text) {
  const address = text.replace(/%.*$/, '') // zone d'interface : fe80::1%eth0
  if (!/^[0-9a-f:.]+$/i.test(address) || (address.match(/::/g) || []).length > 1) return null

  // IPv4 finale (::ffff:1.2.3.4) : remplacée par un repère « x », puis par ses deux groupes de 16 bits
  let ipv4Groups = []
  let groupsText = address
  const embedded = address.match(/(\d+\.\d+\.\d+\.\d+)$/)
  if (embedded) {
    const ipv4 = parseIPv4(embedded[1])
    if (ipv4 === null) return null
    ipv4Groups = [ipv4 >> 16n, ipv4 & 0xffffn].map(group => group.toString(16))
    groupsText = address.slice(0, -embedded[1].length) + 'x'
  }
  const split = text => (text ? text.split(':').flatMap(group => (group === 'x' ? ipv4Groups : [group])) : [])

  const [head, tail] = groupsText.split('::')
  let groups = split(head)
  if (tail === undefined) {
    if (groups.length !== 8) return null
  } else {
    const right = split(tail)
    if (groups.length + right.length > 7) return null
    groups = [...groups, ...Array(8 - groups.length - right.length).fill('0'), ...right]
  }

  let value = 0n
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/i.test(group)) return null
    value = (value << 16n) + BigInt(`0x${group}`)
  }
  return value
}

/**
 * Tout ce qu'on peut dire d'une adresse sans réseau, ou null si ce n'est pas une IP valide.
 * @param {string} input
 * @returns {IpAnalysis | null}
 */
export function analyse(input) {
  const ipv4 = parseIPv4(input)
  if (ipv4 !== null) return describe(input, ipv4, 4)
  const ipv6 = parseIPv6(input)
  return ipv6 === null ? null : describe(input, ipv6, 6)
}

function describe(input, value, version) {
  const family = version === 4 ? IPV4 : IPV6
  const ranges = family.ranges
    .filter(([cidr]) => inRange(value, cidr, family))
    .map(([cidr, label]) => ({ cidr, label }))
  const forms = family.forms(value)
  const analysis = {
    version,
    input,
    canonical: forms.canonical,
    expanded: forms.expanded,
    integer: value.toString(),
    hex: `0x${value.toString(16).padStart(family.bits / 4, '0')}`,
    binary: value.toString(2).padStart(family.bits, '0').match(family.binaryGroup).join(family.separator),
    reverse_pointer: forms.reversePointer,
    is_public: family.isPublic(value, ranges),
    special_ranges: ranges,
  }
  if (version === 4) analysis.historic_class = historicClass(value)
  return analysis
}

const IPV4 = {
  bits: 32,
  parse: parseIPv4,
  ranges: SPECIAL_RANGES_V4,
  binaryGroup: /.{8}/g,
  separator: '.',
  isPublic: (_value, ranges) => ranges.length === 0,
  forms(value) {
    const octets = [24n, 16n, 8n, 0n].map(shift => Number((value >> shift) & 0xffn))
    const dotted = octets.join('.')
    return { canonical: dotted, expanded: dotted, reversePointer: `${[...octets].reverse().join('.')}.in-addr.arpa` }
  },
}

const IPV6 = {
  bits: 128,
  parse: parseIPv6,
  ranges: SPECIAL_RANGES_V6,
  binaryGroup: /.{16}/g,
  separator: ':',
  isPublic: (value, ranges) =>
    ranges.every(({ cidr }) => IPV6_TRANSITION_RANGES.has(cidr)) && inRange(value, IPV6_GLOBAL_UNICAST, IPV6),
  forms(value) {
    const groups = Array.from({ length: 8 }, (_, i) => Number((value >> BigInt(112 - 16 * i)) & 0xffffn).toString(16))
    const expanded = groups.map(group => group.padStart(4, '0')).join(':')
    const nibbles = expanded.replaceAll(':', '').split('').reverse()
    return { canonical: compressIPv6(groups), expanded, reversePointer: `${nibbles.join('.')}.ip6.arpa` }
  },
}

function inRange(value, cidr, family) {
  const [base, prefixLength] = cidr.split('/')
  const hostBits = BigInt(family.bits - Number(prefixLength))
  return (value >> hostBits) === (family.parse(base) >> hostBits)
}

/** Forme compressée (RFC 5952) : la première plus longue suite d'au moins deux groupes nuls devient « :: ». */
function compressIPv6(groups) {
  let longest = { start: 0, length: 0 }
  let start = -1
  groups.forEach((group, i) => {
    if (group !== '0') {
      start = -1
      return
    }
    if (start < 0) start = i
    if (i - start + 1 > longest.length) longest = { start, length: i - start + 1 }
  })
  if (longest.length < 2) return groups.join(':')
  const before = groups.slice(0, longest.start).join(':')
  const after = groups.slice(longest.start + longest.length).join(':')
  return `${before}::${after}`
}

function historicClass(value) {
  const firstOctet = Number(value >> 24n)
  if (firstOctet < 128) return 'A'
  if (firstOctet < 192) return 'B'
  if (firstOctet < 224) return 'C'
  if (firstOctet < 240) return 'D (multicast)'
  return 'E (réservé)'
}

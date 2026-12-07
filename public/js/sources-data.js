/* Sources interrogées et appels effectués, décrits sur la page Sources ; `label` résume chaque source
   dans la fiche de la page d'analyse.
   Doit rester alignée avec src/sources.ts et public/js/browser-sources.js (vérifié par test/sources-data.test.mjs).
   {ip} = l'adresse analysée, {ptr} = son nom inversé (ex. 4.3.2.1.in-addr.arpa), {rev} = IPv4 inversée (ex. 4.3.2.1).
   Les quotas gratuits sont indicatifs : ils évoluent, la documentation de chaque service fait foi. */

export const GROUPS = [
  ['geo', 'Localisation et réseau'],
  ['registry', 'Registres et DNS'],
  ['threat', 'Exposition et réputation'],
  ['browser', 'Appels propres au navigateur'],
]

export const SOURCES = [
  {
    name: 'ipwho.is', group: 'geo', doc: 'https://ipwhois.io/documentation',
    label: 'Géoloc, FAI, ASN, fuseau',
    calls: ['GET https://ipwho.is/{ip}'],
    gets: 'Pays, région, ville, coordonnées, fuseau, FAI, organisation, ASN, domaine du réseau',
    key: null, quota: 'Gratuit, usage non commercial', modes: ['proxy', 'navigateur'],
  },
  {
    name: 'ipapi.co', group: 'geo', doc: 'https://ipapi.co/api/',
    label: 'Géoloc, devise, langues',
    calls: ['GET https://ipapi.co/{ip}/json/'],
    gets: 'Géolocalisation, devise, langues, indicatif, ASN et organisation',
    key: null, quota: 'Environ 1 000 requêtes par jour sans compte', modes: ['proxy', 'navigateur'],
  },
  {
    name: 'ip-api.com', group: 'geo', doc: 'https://ip-api.com/docs',
    label: 'Géoloc, proxy, hébergeur, mobile',
    calls: ['GET http://ip-api.com/json/{ip}?fields=66846719'],
    gets: 'Géolocalisation, ISP, organisation, AS, reverse DNS, et surtout les indicateurs proxy, hébergeur et mobile',
    key: null, quota: '45 requêtes par minute, usage non commercial',
    note: 'Offre gratuite en HTTP uniquement : appelée côté serveur seulement, la page ne peut pas le faire en HTTPS.',
    modes: ['proxy'],
  },
  {
    name: 'ipinfo.io', group: 'geo', doc: 'https://ipinfo.io/developers',
    label: 'Géoloc, org, hostname',
    calls: ['GET https://ipinfo.io/{ip}/json', 'en-tête Authorization: Bearer {IPINFO_TOKEN} (optionnel)'],
    gets: 'Ville, région, pays, coordonnées, organisation (ASN), hostname, code postal, fuseau',
    key: 'IPINFO_TOKEN (optionnelle, augmente le quota)', quota: 'Limité sans jeton', modes: ['proxy', 'navigateur'],
  },
  {
    name: 'rdap', group: 'registry', doc: 'https://about.rdap.org/',
    label: 'Whois officiel (RIR)',
    calls: ['GET https://rdap.org/ip/{ip}', 'redirigé vers le registre compétent (ARIN, RIPE NCC, APNIC, LACNIC, AFRINIC)'],
    gets: 'Whois officiel : bloc réseau, nom et handle, dates, organisation titulaire, contacts abuse, technique et routage',
    key: null, quota: 'Gratuit', modes: ['proxy', 'navigateur'],
  },
  {
    name: 'reverse_dns', group: 'registry', doc: 'https://developers.google.com/speed/public-dns/docs/doh/json',
    label: 'PTR via Google DNS',
    calls: ['GET https://dns.google/resolve?name={ptr}&type=PTR'],
    gets: 'Nom(s) d\'hôte associé(s) à l\'IP (enregistrement PTR)',
    key: null, quota: 'Gratuit', modes: ['proxy', 'navigateur'],
  },
  {
    name: 'ripestat_prefix', group: 'registry', doc: 'https://stat.ripe.net/docs/data-api/api-endpoints/prefix-overview',
    label: 'Préfixe annoncé + ASN',
    calls: ['GET https://stat.ripe.net/data/prefix-overview/data.json?resource={ip}&sourceapp=ip-check'],
    gets: 'Préfixe annoncé en BGP, ASN d\'origine et son titulaire, bloc IANA',
    key: null, quota: 'Gratuit', modes: ['proxy', 'navigateur'],
  },
  {
    name: 'ripestat_abuse', group: 'registry', doc: 'https://stat.ripe.net/docs/data-api/api-endpoints/abuse-contact-finder',
    label: 'Contact abuse',
    calls: ['GET https://stat.ripe.net/data/abuse-contact-finder/data.json?resource={ip}&sourceapp=ip-check'],
    gets: 'Adresse(s) de contact abuse et registre faisant autorité',
    key: null, quota: 'Gratuit', modes: ['proxy', 'navigateur'],
  },
  {
    name: 'ripestat_rir', group: 'registry', doc: 'https://stat.ripe.net/docs/data-api/api-endpoints/rir-stats-country',
    label: 'Pays d\'allocation RIR',
    calls: ['GET https://stat.ripe.net/data/rir-stats-country/data.json?resource={ip}&sourceapp=ip-check'],
    gets: 'Pays d\'allocation déclaré par le registre (peut différer de la géolocalisation réelle)',
    key: null, quota: 'Gratuit', modes: ['proxy', 'navigateur'],
  },
  {
    name: 'shodan_internetdb', group: 'threat', doc: 'https://internetdb.shodan.io/',
    label: 'Ports ouverts, CVE, tags',
    calls: ['GET https://internetdb.shodan.io/{ip}'],
    gets: 'Ports ouverts, CVE connues, tags (cloud, vpn, self-signed…), hostnames. Un 404 signifie « rien de connu ».',
    key: null, quota: 'Gratuit, usage non commercial', modes: ['proxy', 'navigateur'],
  },
  {
    name: 'tor_exit', group: 'threat', doc: 'https://check.torproject.org/torbulkexitlist',
    label: 'Sorties Tor officielles',
    calls: ['GET https://check.torproject.org/torbulkexitlist (liste complète, gardée en cache 1 h)'],
    gets: 'Si l\'IP est un nœud de sortie Tor. La comparaison est faite sur le serveur : l\'IP analysée n\'est pas envoyée au projet Tor.',
    key: null, quota: 'Gratuit', modes: ['proxy'],
  },
  {
    name: 'dnsbl', group: 'threat', doc: 'https://www.spamcop.net/fom-serve/cache/291.html',
    label: 'Listes noires spam (IPv4)',
    calls: ['GET https://dns.google/resolve?name={rev}.{liste}&type=A', 'listes : bl.spamcop.net, dnsbl-1.uceprotect.net, psbl.surriel.com, dnsbl.dronebl.org (les trois premières en mode navigateur)'],
    gets: 'Présence de l\'IP dans des listes noires anti-spam (IPv4 uniquement)',
    key: null, quota: 'Gratuit, usage raisonnable', modes: ['proxy', 'navigateur'],
  },
  {
    name: 'greynoise', group: 'threat', doc: 'https://docs.greynoise.io/reference/get_v3-community-ip',
    label: 'Scanner / bruit Internet',
    calls: ['GET https://api.greynoise.io/v3/community/{ip}', 'en-tête key: {GREYNOISE_KEY} (optionnel)'],
    gets: 'Si l\'IP scanne Internet (noise), si c\'est un service connu (RIOT), classification bénigne ou malveillante. Un 404 signifie « non observée ».',
    key: 'GREYNOISE_KEY (optionnelle)', quota: 'API community, quota bas sans clé', modes: ['proxy'],
  },
  {
    name: 'abuseipdb', group: 'threat', doc: 'https://docs.abuseipdb.com/#check-endpoint',
    label: 'Signalements d\'abus',
    calls: ['GET https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90&verbose', 'en-tête Key: {ABUSEIPDB_KEY}'],
    gets: 'Score de confiance d\'abus (0 à 100), nombre de signalements sur 90 jours, type d\'usage, domaine, Tor',
    key: 'ABUSEIPDB_KEY (requise)', quota: 'Gratuit avec compte, environ 1 000 requêtes par jour', modes: ['proxy'],
  },
  {
    name: 'proxycheck.io', group: 'threat', doc: 'https://proxycheck.io/api/',
    label: 'Détection VPN / proxy',
    calls: ['GET https://proxycheck.io/v2/{ip}?vpn=3&asn=1&risk=2&port=1&seen=1&key={PROXYCHECK_KEY}'],
    gets: 'Détection proxy et VPN, score de risque, plage et fournisseur, géolocalisation',
    key: 'PROXYCHECK_KEY (optionnelle)', quota: 'Environ 100 par jour sans clé, 1 000 avec', modes: ['proxy'],
  },
  {
    name: 'ipqualityscore', group: 'threat', doc: 'https://www.ipqualityscore.com/documentation/proxy-detection-api/overview',
    label: 'Score de fraude, VPN, bot',
    calls: ['GET https://ipqualityscore.com/api/json/ip/{IPQS_KEY}/{ip}?strictness=1&allow_public_access_points=true'],
    gets: 'Score de fraude (0 à 100), VPN, proxy, Tor, bot, abus récents, FAI',
    key: 'IPQS_KEY (requise)', quota: 'Gratuit avec compte, environ 5 000 requêtes par mois', modes: ['proxy'],
  },
  {
    name: 'virustotal', group: 'threat', doc: 'https://docs.virustotal.com/reference/ip-info',
    label: 'Réputation multi-antivirus',
    calls: ['GET https://www.virustotal.com/api/v3/ip_addresses/{ip}', 'en-tête x-apikey: {VIRUSTOTAL_KEY}'],
    gets: 'Verdicts d\'environ 90 moteurs (seuls les positifs sont gardés), réputation, votes, réseau, tags. Les doublons RDAP et whois sont retirés.',
    key: 'VIRUSTOTAL_KEY (requise)', quota: 'Gratuit avec compte, environ 500 par jour et 4 par minute', modes: ['proxy'],
  },
  {
    name: 'Mon IP', group: 'browser', doc: 'https://www.ipify.org/',
    calls: ['GET https://api64.ipify.org?format=json'],
    gets: 'Ton adresse IP publique, uniquement quand tu cliques sur « Mon IP »',
    key: null, quota: 'Gratuit', modes: ['navigateur'],
  },
  {
    name: 'Résolution de domaine', group: 'browser', doc: 'https://developers.google.com/speed/public-dns/docs/doh/json',
    calls: ['GET https://dns.google/resolve?name={domaine}&type=A', 'GET https://dns.google/resolve?name={domaine}&type=AAAA'],
    gets: 'Les adresses du domaine saisi ; la première est ensuite analysée',
    key: null, quota: 'Gratuit', modes: ['navigateur'],
  },
]

/** Résumé court de chaque source interrogée, par nom. */
export const SOURCE_LABELS = Object.fromEntries(SOURCES.filter(source => source.label).map(source => [source.name, source.label]))

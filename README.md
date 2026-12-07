# IP Check

Colle une adresse IPv4, IPv6 ou un nom de domaine et obtiens tout ce qu'on peut savoir sur cette IP, au format JSON.

- **Analyse locale** : version, formes compressée et développée, écriture en entier, en hexadécimal et en binaire, nom PTR, plages spéciales (RFC 1918, CGNAT, loopback, ULA, documentation…).
- **Réseau et localisation** : pays, ville, coordonnées, fuseau horaire, FAI, ASN, préfixe annoncé, whois RDAP, reverse DNS, contact abuse.
- **Exposition et réputation** : ports ouverts et CVE (Shodan InternetDB), sortie Tor, VPN et proxy, hébergeur, listes noires anti-spam, AbuseIPDB, GreyNoise, VirusTotal, IPQualityScore.

Les adresses privées ou réservées ne déclenchent aucune requête.

## Fonctionnement

```
public/                    page statique (HTML, CSS, JS, sans dépendance), logo, page Sources, _headers
src/core.ts                proxy /api/ip : les 17 sources, validation, cache — sans API propre à un hébergeur
worker/index.ts            adaptateur Cloudflare Workers (KV, limite de débit)
api/ip.ts                  adaptateur Vercel Functions (Runtime Cache, limite de débit en mémoire)
netlify/functions/ip.mts   adaptateur Netlify Functions (Blobs, limite de débit)
wrangler.jsonc             configuration Cloudflare
vercel.json                configuration Vercel (dossier public, durée, en-têtes de sécurité)
test/                      tests (node:test)
```

**Interface** : sur grand écran, la fiche de synthèse (localisation, réseau, jauges de risque, exposition) et un explorateur JSON occupent chacun toute la hauteur, avec défilement indépendant. L'explorateur est repliable et filtrable par source, avec recherche (`/` pour y accéder, Entrée pour passer au résultat suivant), copie de la partie affichée et téléchargement du JSON complet. Sur mobile, deux onglets « Résumé » et « JSON ».

**Design** : [Foulée](https://design.byj6n.fr/) ([design-j6n](https://github.com/J-Dudek/design-j6n) 0.3.0, thème « moderne » via `data-j6n-theme="moderne"`), copié tel quel dans `public/vendor/design-j6n/` avec ses polices auto-hébergées (Inter, JetBrains Mono) : aucune ressource tierce n'est chargée.

La page **Sources** (`/sources.html`) détaille chaque appel : requête exacte, données récupérées, clé nécessaire, quota et mode (proxy ou navigateur). Elle affiche aussi le statut de chaque appel lors de ta dernière analyse. Un test vérifie qu'elle reste alignée avec le code.

La page appelle d'abord `/api/ip?ip=…`. Si le proxy n'est pas disponible (par exemple si la page est hébergée seule), elle interroge directement depuis le navigateur les sources gratuites qui le permettent.

Le proxy :
- garde les clés d'API côté serveur ;
- met les résultats en cache (Workers KV, Runtime Cache Vercel ou Netlify Blobs, 6 h par défaut) ;
- limite le nombre de requêtes (30 par minute et par IP) ;
- refuse toute entrée qui n'est pas une IP publique valide.

## Déploiement

### Cloudflare Workers (recommandé, offre gratuite)

Dans le tableau de bord Cloudflare : **Workers & Pages → Créer → Importer un dépôt** → `J-Dudek/ip-check`, nom du Worker **`ip-check`** (doit correspondre à `name` dans `wrangler.jsonc`), commande de build vide, commande de déploiement `npx wrangler deploy`. Chaque push sur `main` redéploie.

Au premier déploiement, Wrangler crée tout seul le namespace KV du cache. Les fichiers statiques sont servis gratuitement et sans limite ; seul `/api/ip` exécute le Worker (100 000 requêtes par jour en gratuit).

En local : `npx wrangler dev`, puis `npx wrangler deploy`.

### Vercel (offre Hobby, gratuite, usage personnel)

**Add New → Project** → importer `J-Dudek/ip-check`, framework « Other » : tout le reste (installation, dossier `public`, durée de la fonction, en-têtes de sécurité) est dans `vercel.json`. Chaque push sur `main` redéploie.

Domaine personnalisé : **Settings → Domains** → `checkip.byj6n.fr`, puis créer chez le registrar le CNAME indiqué par Vercel. Pas besoin de déplacer le DNS ; le certificat HTTPS est automatique.

Le cache utilise le Runtime Cache Vercel (facturé à l'usage, partagé entre projets sur Hobby) : `IP_CHECK_RUNTIME_CACHE=off` le désactive.

### Netlify

En reliant ce dépôt (aucune commande de build), ou `npx netlify deploy --prod`. Attention : sur l'offre gratuite à crédits, chaque déploiement en production consomme 15 crédits sur 300 par mois.

### Variables d'environnement (toutes optionnelles)

Cloudflare : **Worker → Paramètres → Variables et secrets**, type **Secret**. Vercel : **Settings → Environment Variables**. Netlify : variables d'environnement avec le scope **Functions**. Voir `.env.example`.

| Variable | Rôle |
|---|---|
| `ACCESS_TOKEN` | Protège `/api/ip` : il faut alors l'envoyer dans l'en-tête `x-access-token` (champ « Réglages du proxy » sur la page) |
| `CACHE_TTL_HOURS` | Durée du cache (6 par défaut) |
| `ABUSEIPDB_KEY`, `VIRUSTOTAL_KEY`, `IPQS_KEY` | Activent ces sources |
| `PROXYCHECK_KEY`, `IPINFO_TOKEN`, `GREYNOISE_KEY` | Augmentent les quotas de sources qui fonctionnent déjà sans clé |

Une source dont la clé manque apparaît comme `skipped` dans le JSON.

## API

```
GET /api/ip?ip=8.8.8.8
GET /api/ip?ip=2001:4860:4860::8888&nocache=1
```

| Code | Signification |
|---|---|
| 200 | `{ ip, version, generated_at, duration_ms, cache, sources: { <source>: { ok, ms, data \| error \| skipped } } }` |
| 400 | Entrée invalide |
| 401 | Jeton manquant ou incorrect |
| 405 | Méthode autre que GET |
| 422 | IP non routable |
| 429 | Limite de requêtes atteinte |

## Sécurité

- **Pas de SSRF** : seules les IP validées (`public/ip-utils.js`, le même code que la page) et hors plages privées ou réservées sont acceptées (y compris `::ffff:127.0.0.1` et `169.254.169.254`), et les URL appelées sont fixes.
- **Aucune fuite de clé** : le jeton ipinfo passe en en-tête, les erreurs renvoyées sont génériques et ne contiennent jamais d'URL.
- **Jeton d'accès** : comparé en temps constant, accepté uniquement en en-tête, gardé côté navigateur en `sessionStorage`.
- **Page statique** : CSP stricte (`script-src 'self'`, aucun script ni style inline, aucune ressource tierce), `frame-ancestors 'none'`, HSTS, `nosniff`, `no-referrer`.
- **Données externes** : toujours échappées avant affichage.

À noter : ip-api.com n'est accessible qu'en HTTP dans son offre gratuite. Le proxy l'appelle donc en clair. Ses données sont traitées comme non fiables, au même titre que celles des autres sources.

## Tests

```sh
npm run check   # typage strict + tests
```

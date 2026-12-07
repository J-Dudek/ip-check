#!/usr/bin/env bash
# Test de fumée : démarre le Worker dans le vrai runtime Cloudflare (wrangler dev, local)
# et vérifie les pages, les en-têtes de sécurité et la validation de /api/ip.
set -euo pipefail
PORT=${PORT:-8799}
B="http://127.0.0.1:$PORT"
LOG=$(mktemp)
npx wrangler dev --port "$PORT" --ip 127.0.0.1 >"$LOG" 2>&1 &
PID=$!
trap 'kill $PID 2>/dev/null || true' EXIT
for _ in $(seq 1 60); do curl -s -o /dev/null "$B/logo.svg" && break; sleep 1; done

fail=0
check() { # attendu, description, commande…
  local want=$1 desc=$2; shift 2
  local got; got=$("$@" || true)
  if [ "$got" = "$want" ]; then echo "OK   $desc"; else echo "FAIL $desc (attendu $want, obtenu $got)"; fail=1; fi
}
code() { curl -s -o /dev/null -w "%{http_code}" "$@"; }
check 200 "accueil /"                         code "$B/"
check 200 "page Sources (redirection suivie)" code -L "$B/sources.html"
check 200 "logo"                              code "$B/logo.svg"
check 200 "police Foulée"                     code "$B/vendor/design-j6n/fonts/inter-latin-var.woff2"
check 404 "_headers non exposé"               code "$B/_headers"
check 400 "api : entrée invalide"             code "$B/api/ip?ip=pasuneip"
check 422 "api : IP interne refusée"          code "$B/api/ip?ip=169.254.169.254"
check 405 "api : POST refusé"                 code -X POST "$B/api/ip?ip=1.1.1.1"
check 404 "api : route inconnue"              code "$B/api/autre"
check 1   "CSP sur l'accueil"                 bash -c "curl -sI '$B/' | grep -ci \"^content-security-policy: default-src 'none'\""
check 1   "nosniff sur l'API"                 bash -c "curl -sI '$B/api/ip?ip=pasuneip' | grep -ci '^x-content-type-options: nosniff'"
if [ $fail -ne 0 ]; then echo "--- log wrangler ---"; tail -40 "$LOG"; exit 1; fi

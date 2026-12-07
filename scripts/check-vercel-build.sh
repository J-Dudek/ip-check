#!/usr/bin/env bash
# Construit le projet avec le vrai « vercel build » (hors ligne, sans compte),
# puis exécute la fonction produite : elle doit répondre 200 / 422 / 400.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
cd "$ROOT" && git ls-files -co --exclude-standard | tar -cf - -T - | tar -xf - -C "$TMP"
cd "$TMP"
mkdir -p .vercel
echo '{"projectId":"prj_local","orgId":"team_local","settings":{"framework":null,"buildCommand":"","installCommand":"npm ci --omit=dev","outputDirectory":"public","nodeVersion":"22.x"}}' > .vercel/project.json
npm ci --omit=dev --silent
npx -y vercel@68 build --yes > build.log 2>&1 || { cat build.log; exit 1; }
if grep -E "error TS|Error:" build.log; then echo "FAIL build vercel : erreurs ci-dessus"; exit 1; fi
FUNC="$TMP/.vercel/output/functions/api/ip.func/api/ip.js"
test -f "$FUNC" || { echo "FAIL fonction api/ip absente du build"; exit 1; }
test ! -e "$TMP/.vercel/output/static/_headers" || echo "note : _headers présent en local ; exclu à l'envoi par .vercelignore"
node --input-type=module - "$FUNC" <<'JS'
const mod = await import(process.argv[2])
const h = mod.default?.default ?? mod.default
globalThis.fetch = async u => Response.json({ from: new URL(String(u)).host })
let fail = 0
for (const [q, want] of [["ip=8.8.4.4", 200], ["ip=169.254.169.254", 422], ["ip=pasuneip", 400]]) {
  const r = await h.fetch(new Request("https://x.vercel.app/api/ip?" + q))
  const ok = r.status === want
  if (!ok) fail = 1
  console.log(`${ok ? "OK  " : "FAIL"} fonction Vercel ${q} -> ${r.status}`)
}
process.exit(fail)
JS

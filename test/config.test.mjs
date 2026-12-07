// Les en-têtes de sécurité doivent être identiques sur les trois hébergeurs.
import { test } from "node:test"
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"

const read = f => readFileSync(new URL("../" + f, import.meta.url), "utf8")
const fromHeadersFile = Object.fromEntries([...read("public/_headers").matchAll(/^  ([A-Za-z-]+): (.*)$/gm)].map(m => [m[1], m[2]]))

test("public/_headers contient la CSP stricte", () => {
  assert.match(fromHeadersFile["Content-Security-Policy"], /^default-src 'none'; script-src 'self';/)
  assert.ok(!/unsafe-inline|unsafe-eval/.test(fromHeadersFile["Content-Security-Policy"]))
})

test("vercel.json reprend exactement les en-têtes de public/_headers, hors /api", () => {
  const v = JSON.parse(read("vercel.json"))
  assert.equal(v.headers.length, 1)
  assert.equal(v.headers[0].source, "/((?!api/).*)")
  assert.deepEqual(Object.fromEntries(v.headers[0].headers.map(h => [h.key, h.value])), fromHeadersFile)
})

test("_headers n'est pas publié sur Vercel", () => {
  assert.match(read(".vercelignore"), /^public\/_headers$/m)
})

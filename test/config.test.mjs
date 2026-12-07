// En-têtes de sécurité des pages, déclarés dans vercel.json
import { test } from "node:test"
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"

const read = path => readFileSync(new URL("../" + path, import.meta.url), "utf8")
const vercel = JSON.parse(read("vercel.json"))
const pageHeaders = Object.fromEntries(vercel.headers[0].headers.map(h => [h.key, h.value]))
const csp = pageHeaders["Content-Security-Policy"]

test("vercel.json : en-têtes de sécurité sur toutes les pages, hors /api", () => {
  assert.equal(vercel.headers.length, 1)
  assert.equal(vercel.headers[0].source, "/((?!api/).*)")
  for (const name of ["X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Strict-Transport-Security"])
    assert.ok(pageHeaders[name], name)
})

test("CSP stricte : rien d'inline, aucune ressource tierce hors appels d'API", () => {
  assert.match(csp, /^default-src 'none'; script-src 'self'; style-src 'self';/)
  assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval/)
})

test("chaque hôte appelé par le navigateur est autorisé par la CSP (connect-src)", () => {
  const connect = csp.match(/connect-src ([^;]+)/)[1].split(" ")
  const hosts = [...read("public/app.js").matchAll(/https:\/\/([a-z0-9-]+\.[a-z0-9.-]+)/g)].map(m => m[1])
  for (const host of hosts.filter(h => !/openstreetmap|nvd\.nist/.test(h))) // liens cliquables, pas des appels
    assert.ok(connect.includes(`https://${host}`), host)
})

// Modules de la page sans DOM : gabarit HTML, synthèse, statut des appels
import { test } from "node:test"
import assert from "node:assert/strict"
import { html } from "../public/js/dom.js"
import { analyse } from "../public/js/ip-utils.js"
import { outcomeLabel, outcomeTotals } from "../public/js/outcomes.js"
import { privateSummary, summarise } from "../public/js/summary.js"

test("html`` échappe toute valeur insérée, attributs compris", () => {
  const value = `<img src=x onerror="alert(1)">&'`
  assert.equal(String(html`<p title="${value}">${value}</p>`),
    `<p title="&lt;img src=x onerror=&quot;alert(1)&quot;&gt;&amp;&#39;">&lt;img src=x onerror=&quot;alert(1)&quot;&gt;&amp;&#39;</p>`)
})

test("html`` : fragments imbriqués intacts, tableaux concaténés, valeurs vides omises", () => {
  const items = ["a<b", "c"].map(x => html`<li>${x}</li>`)
  assert.equal(String(html`<ul>${items}</ul>`), "<ul><li>a&lt;b</li><li>c</li></ul>")
  assert.equal(String(html`${undefined}${null}${false}${0}`), "0")
})

const ok = data => ({ ok: true, data })

test("synthèse : première source qui répond, dans l'ordre de fiabilité", () => {
  const address = analyse("8.8.8.8")
  const summary = summarise({
    "ipwho.is": { ok: false, error: "timeout" },
    "ipapi.co": ok({ country_name: "France", city: "Paris", asn: "AS3215", org: "Orange" }),
    "ipinfo.io": ok({ city: "Lyon", loc: "48.85,2.35", hostname: "h.example" }),
    reverse_dns: ok({ ptr: [] }),
    dnsbl: ok([{ list: "a", listed: true }, { list: "b", listed: false }]),
    "proxycheck.io": ok({ "8.8.8.8": { vpn: "yes", proxy: "no", risk: 12 } }),
  }, address)
  assert.equal(summary.country, "France")
  assert.equal(summary.city, "Paris")
  assert.equal(summary.latitude, 48.85)
  assert.equal(summary.asn, "AS3215")
  assert.equal(summary.ptr, "h.example") // une liste PTR vide ne masque pas les autres sources
  assert.deepEqual(summary.blacklisted, ["a"])
  assert.deepEqual(summary.threat, { vpn: true, proxy: false, proxycheck_risk: 12 })
  assert.equal(summary.region, undefined) // champs vides retirés
})

test("synthèse d'une adresse privée", () => {
  assert.deepEqual(privateSummary(analyse("10.0.0.1")).ranges, ["Privé (RFC 1918)"])
})

test("statut d'un appel et bilan", () => {
  assert.equal(outcomeLabel({ ok: true, ms: 42 }), "42 ms")
  assert.equal(outcomeLabel({ ok: true, http_status: 404, ms: 9 }), "rien de connu")
  assert.equal(outcomeLabel({ ok: true, skipped: "clé absente" }), "ignorée")
  assert.equal(outcomeLabel({ ok: false, http_status: 503 }), "HTTP 503")
  assert.equal(outcomeTotals([{ ok: true }, { ok: false }, { ok: true, skipped: "x" }]), "1 ok · 1 en échec · 1 ignorée(s)")
  assert.equal(outcomeTotals([{ ok: true }], ", "), "1 ok")
})

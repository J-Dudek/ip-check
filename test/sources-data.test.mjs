// La page « Sources » doit décrire exactement ce que le code appelle.
import { test } from "node:test"
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { SOURCES, GROUPS } from "../public/sources-data.js"

const fn = readFileSync(new URL("../netlify/functions/ip.mts", import.meta.url), "utf8")
const app = readFileSync(new URL("../public/app.js", import.meta.url), "utf8")
const block = (src, start, end) => src.slice(src.indexOf(start), src.indexOf(end, src.indexOf(start)))

// noms des sources dans le code
// clés de premier niveau de l'objet SOURCES : "nom": …  ou  nom: …  ou  nom,  (propriété abrégée)
const serverNames = [...block(fn, "const SOURCES", "\n}\n").matchAll(/^\s{2}("[^"]+"|[a-z_.]+)\s*[:,]/gm)].map(m => m[1].replace(/"/g, ""))
const browserNames = [...block(app, "const SOURCES = [", "\n]\n").matchAll(/^\s{2}\['([^']+)'/gm)].map(m => m[1])
const documented = SOURCES.filter(s => s.group !== "browser")

test("les noms extraits du code sont cohérents", () => {
  assert.equal(serverNames.length, 17, serverNames.join(","))
  assert.equal(browserNames.length, 10, browserNames.join(","))
})

test("chaque source du proxy est documentée avec le mode proxy, et inversement", () => {
  const doc = new Set(documented.filter(s => s.modes.includes("proxy")).map(s => s.name))
  assert.deepEqual([...doc].sort(), [...serverNames].sort())
})

test("chaque source du mode navigateur est documentée avec le mode navigateur, et inversement", () => {
  const doc = new Set(documented.filter(s => s.modes.includes("navigateur")).map(s => s.name))
  assert.deepEqual([...doc].sort(), [...browserNames].sort())
})

test("chaque hôte documenté est réellement appelé dans le code", () => {
  for (const s of SOURCES) for (const c of s.calls) for (const m of c.matchAll(/https?:\/\/([a-z0-9.-]+)/gi)) {
    const host = m[1]
    if (host === "rdap.org" || s.name === "rdap") { assert.ok(fn.includes("rdap.org")); continue }
    assert.ok(fn.includes(host) || app.includes(host), `${s.name} : ${host} absent du code`)
  }
})

test("chaque hôte du code est documenté", () => {
  const doc = SOURCES.flatMap(s => s.calls).join(" ")
  for (const src of [fn, app]) for (const m of src.matchAll(/https?:\/\/([a-z0-9-]+\.[a-z0-9.-]+)/gi)) {
    const host = m[1]
    if (/openstreetmap|nvd\.nist|github/.test(host)) continue // liens cliquables, pas des appels
    assert.ok(doc.includes(host), `${host} appelé mais non documenté`)
  }
})

test("structure des fiches", () => {
  const groups = new Set(GROUPS.map(g => g[0]))
  for (const s of SOURCES) {
    assert.ok(groups.has(s.group), s.name)
    assert.ok(s.calls.length && s.gets && s.quota && s.modes.length, s.name)
    assert.match(s.doc, /^https:\/\//, s.name)
  }
  // aucune valeur de clé ne doit apparaître, seulement des noms de variables
  assert.ok(!/[A-Za-z0-9]{32,}/.test(JSON.stringify(SOURCES)))
})

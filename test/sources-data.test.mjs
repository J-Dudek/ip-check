// La page Sources doit décrire exactement ce que le code appelle.
import { test } from "node:test"
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { BROWSER_SOURCES } from "../public/js/browser-sources.js"
import { GROUPS, SOURCES, SOURCE_LABELS } from "../public/js/sources-data.js"
import { SOURCES as PROXY_SOURCES } from "../src/sources.ts"

const read = path => readFileSync(new URL("../" + path, import.meta.url), "utf8")
const code = read("src/sources.ts") + read("public/js/browser-sources.js")
const documented = SOURCES.filter(source => source.group !== "browser")
const namesWithMode = mode => documented.filter(source => source.modes.includes(mode)).map(source => source.name).sort()
const hostsIn = text => [...text.matchAll(/https?:\/\/([a-z0-9-]+\.[a-z0-9.-]+)/gi)].map(match => match[1])

test("17 sources côté proxy, 10 en mode navigateur", () => {
  assert.equal(Object.keys(PROXY_SOURCES).length, 17)
  assert.equal(Object.keys(BROWSER_SOURCES).length, 10)
})

test("chaque source du proxy est documentée avec le mode proxy, et inversement", () => {
  assert.deepEqual(namesWithMode("proxy"), Object.keys(PROXY_SOURCES).sort())
})

test("chaque source du mode navigateur est documentée avec le mode navigateur, et inversement", () => {
  assert.deepEqual(namesWithMode("navigateur"), Object.keys(BROWSER_SOURCES).sort())
})

test("chaque source interrogée a un libellé court pour la fiche", () => {
  for (const name of [...Object.keys(PROXY_SOURCES), ...Object.keys(BROWSER_SOURCES)]) assert.ok(SOURCE_LABELS[name], name)
})

test("chaque hôte documenté est réellement appelé dans le code", () => {
  for (const source of SOURCES)
    for (const host of source.calls.flatMap(hostsIn)) assert.ok(code.includes(host), `${source.name} : ${host} absent du code`)
})

test("chaque hôte appelé dans le code est documenté", () => {
  const doc = SOURCES.flatMap(source => source.calls).join(" ")
  for (const host of hostsIn(code)) assert.ok(doc.includes(host), `${host} appelé mais non documenté`)
})

test("structure des fiches", () => {
  const groups = new Set(GROUPS.map(([id]) => id))
  for (const source of SOURCES) {
    assert.ok(groups.has(source.group), source.name)
    assert.ok(source.calls.length && source.gets && source.quota && source.modes.length, source.name)
    assert.match(source.doc, /^https:\/\//, source.name)
  }
  // aucune valeur de clé, seulement des noms de variables
  assert.doesNotMatch(JSON.stringify(SOURCES), /[A-Za-z0-9]{32,}/)
})

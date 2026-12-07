import { test } from "node:test"
import assert from "node:assert/strict"
import { analyse } from "../public/js/ip-utils.js"

test("IPv4 publique", () => {
  const a = analyse("8.8.8.8")
  assert.equal(a.version, 4)
  assert.equal(a.is_public, true)
  assert.equal(a.integer, "134744072")
  assert.equal(a.reverse_pointer, "8.8.8.8.in-addr.arpa")
  assert.equal(a.historic_class, "A")
})

test("plages spéciales IPv4", () => {
  for (const [ip, label] of [["10.1.2.3", "Privé"], ["100.64.0.1", "CGNAT"], ["127.0.0.1", "Loopback"],
    ["169.254.1.1", "Link-local"], ["192.0.2.5", "TEST-NET-1"], ["224.0.0.1", "Multicast"], ["255.255.255.255", "Broadcast"]]) {
    const a = analyse(ip)
    assert.equal(a.is_public, false, ip)
    assert.ok(a.special_ranges.some(r => r.label.includes(label)), ip)
  }
})

test("IPv6 : compression, expansion, PTR", () => {
  const a = analyse("2001:4860:4860:0:0:0:0:8888")
  assert.equal(a.canonical, "2001:4860:4860::8888")
  assert.equal(a.expanded, "2001:4860:4860:0000:0000:0000:0000:8888")
  assert.equal(a.is_public, true)
  assert.ok(a.reverse_pointer.startsWith("8.8.8.8.0.0.0.0") && a.reverse_pointer.endsWith(".ip6.arpa"))
})

test("plages spéciales IPv6", () => {
  for (const ip of ["::1", "::", "fe80::1%eth0", "fd00::1", "ff02::1", "2001:db8::1", "::ffff:192.168.1.1"])
    assert.equal(analyse(ip).is_public, false, ip)
})

test("entrées invalides rejetées", () => {
  for (const s of ["", "1.2.3", "256.1.1.1", "1.2.3.4.5", "01.2.3.4x", "1::2::3", "12345::", "g::1",
    "<script>", "1.2.3.4<img>", "::ffff:999.1.1.1", "a".repeat(500)])
    assert.equal(analyse(s), null, s)
})

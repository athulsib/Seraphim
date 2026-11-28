# 08 - HWID and Attestation

> Part of the **Seraphim v3** design set. Prev: [`07-native-loader.md`](07-native-loader.md) — Next: [`09-key-management.md`](09-key-management.md).

Identity is collected on the client and judged on the server. Two fingerprints exist on purpose. Only one of them spends a seat.

## Two fingerprints

| Fingerprint | Who computes it | What it is | How the server uses it |
| --- | --- | --- | --- |
| Weak hash | Preloader | A single digest of a few environment strings, plus a local compare against a constant. The v2 shape. | Sent as bait costume and as `weak_hash`. Never a seat. It is not the `Load.class` digest. |
| Preloader digest | Runtime-pre | SHA-256 of `me/athishh/seraphim/Load.class`. | The first successful hello stores it. A later different value is weight 100, `preloader checksum mismatch`, before the product jar is sent. Operators do not set it by hand. |
| Strong fingerprint | Runtime-pre, via OSHI and JNA | Several stable machine attributes, normalized, hashed, with component sub-hashes. | The Lukittu hardware identifier. Counts toward `hwidLimit`. |

The preloader does not ship OSHI. A reader of the jar sees the weak hash only.

Disagreement between the costume weak hash and the strong fingerprint is a signal: the preloader was patched, the strong fingerprint was substituted, or the two were collected on different machines. The `Load.class` digest is a separate check. The seat table uses the strong value alone.

> **Measure — Amateur hash beside a real fingerprint**
> - What: the on-disk loader sends a v2-style digest. The streamed runtime sends the composite fingerprint.
> - Why / attack vector: patching the visible check does not move the seat, and patching only one of the two is visible when both arrive.
> - Limitation: a custom client can send any pair. A consistent forged pair spends a real seat, which is the point of the limit.

## Seat limit

Lukittu's `hwidLimit` is the cap on distinct strong fingerprints for that license.

- First time a fingerprint is seen, and the license has a free seat: insert a Lukittu HWID row, allow.
- Fingerprint already on the license: allow.
- A new fingerprint and the row count is already `hwidLimit`: `Terminal`. No image, no artifact.
- Staff delete a row in the dashboard to free a seat. There is no automatic grace for a changed NIC or a reinstalled disk.

That is stricter than a fuzzy match, and it is the policy. Customers who change hardware ask staff to clear the old seat. Document that in the product terms.

> **Measure — Hard seat cap**
> - What: distinct strong fingerprints are capped by `hwidLimit`.
> - Why / attack vector: one purchase cannot quietly run on a reverser's machine and a production machine and a third dump box.
> - Limitation: a forged fingerprint occupies a seat until staff remove it. Legitimate hardware changes need a human.

## What the strong fingerprint contains

Collected in `com.seraphim.runtime.pre.identity`:

- Board and firmware identifiers when the OS exposes them.
- CPU model and topology.
- Primary disk serial.
- Stable NIC hardware addresses.
- OS install identifier.

Hashed as a set of component digests plus one combined digest. Raw serials are not written to the Lukittu row when the digests are enough to enforce equality. The privacy note below still applies: the digest is identifying.

Virtual machines and hosts that withhold serials produce a thinner fingerprint. It still consumes a seat. Scoring may add weight when the fingerprint is mostly empty, because empty fingerprints are easy to share. Emptiness is not, by itself, a hard deny. Paper servers in containers often look thin.

## JVM identity

Class files are Java 21. The client may run on a newer JVM. It reports vendor, version, and a hash of runtime files it is allowed to read (`lib` and `bin`, or the modules image). Many panels mount a JVM the plugin cannot hash. Unreadable is a normal signal, not a failure.

The shipped known-good list, `KNOWN_JVM_HASHES`, is empty. While it is empty, `handleHello` records nothing for the hash. An unknown hash weighs 20 only after an operator puts at least one hash on the list, and only once per license per hash. That weight does not deny a seat. Suspend is a separate sum, at 100 or above. See [`10-deception-and-telemetry.md`](10-deception-and-telemetry.md).

An operator can fill the list later. A hash that is on the list adds no extra weight. A hash that is not on a non-empty list is weight 20. It is not a hard fail.

A custom JVM is how dumps and lie-about-flags happen. The hash raises cost once the list exists. It does not detect a JVM that still matches a published build and hooks elsewhere. Native anti-debug evidence is a separate signal.

> **Measure — Known-good JVM hashes as a signal**
> - What: reported JVM file hashes are compared to a list. The shipped list is empty, so a report records nothing.
> - Why / attack vector: a from-scratch dumping JVM is less likely to match a published build, once that build is on the list.
> - Limitation: panels often cannot read `java.home`. Weight 20, when the list is non-empty, does not deny a seat and does not suspend by itself. Suspend starts at 100.

HotSpot layouts differ by vendor build. The shipped prologue does not write HotSpot flags. See [`07-native-loader.md`](07-native-loader.md).

## Geo and IP

Lukittu already records request IPs. Seraphim adds a country note and keeps the existing blacklist:

- An IP on the team blacklist is a hard deny.
- A hardware identifier on the team blacklist is a hard deny.
- A country on the team blacklist, reached from a Seraphim hello or heartbeat, is a weight-0 note. It is not added to the suspend sum, and it does not refuse the session by itself.
- Datacenter addresses are normal for this product. A Minecraft server is supposed to live in a hosting range. That fact must not be a high weight.

Country never hard-blocks a Seraphim route. VPNs, DDoS egress, and panel proxies change addresses constantly. v2's habit of banning on a country change stays out. An address or fingerprint that staff put on the blacklist still denies.

> **Measure — Country stays a note**
> - What: a country blacklist hit on a Seraphim hello or heartbeat is weight 0.
> - Why / attack vector: a game server in a listed country should not be taken down by a blacklist meant for another product.
> - Limitation: an IP or a hardware identifier on the same blacklist is still a hard deny. Seraphim does not score impossible travel.

## Hard gates versus score

Hard gates:

- License missing, expired, suspended, or revoked.
- Strong fingerprint would exceed `hwidLimit`.
- IP blacklist or hardware blacklist.
- Windows image requested and `windowsAllowed` is false.
- Bad stage token.
- A preloader digest that does not match the digest stored by the first successful hello. Weight 100. The product jar is not sent.

Everything else in this document is score, except that preloader mismatch. One odd JVM hash does not take a production server down. Country on a Seraphim route does not either.

## Privacy

Component digests and IPs are for seat enforcement and abuse review. Say so in the customer terms: what is hashed, how long session rows live, and that staff can see seat counts. Do not collect identifiers this document does not list.

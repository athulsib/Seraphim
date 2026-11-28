# 10 - Deception and Telemetry

> Part of the **Seraphim v3** design set. Prev: [`09-key-management.md`](09-key-management.md) — Next: [`11-tech-stack.md`](11-tech-stack.md).

Deception in Seraphim is the costume and the watermark. It is not a second, clever protection stack hidden inside the preloader. A preloader full of fake sophisticated checks looks like a product that expects reversers. The preloader should look like it expects nobody.

## Costume

The on-disk loader shows a local license compare and a local checksum, then downloads bytes. That is the whole performance. Details are in [`05-preloader.md`](05-preloader.md).

A few accidental-looking leftovers are allowed, because a real amateur leaves them:

- The host `http://loader-backup.invalid`. The honest path never calls it. If a bait body contains it, the server records a honeypot hit of weight 100 and returns no runtime-pre blob.
- A method that looks like "the real verify" and is not called by `Load`. Invoking it means something else called it.

Do not add a fake encryption framework, a fake native stub, or comments that wink at the reader. Do not obfuscate this jar.

> **Measure — Underestimation costume**
> - What: the shipped jar's protection code is the dumb local checks.
> - Why / attack vector: the first patch happens while the attacker is still willing to run our later code, which is when withheld stages and signals work.
> - Limitation: the costume is spent once the community writes it up. It is still cheap, and the later stages do not depend on it for correctness.

> **Measure — Honeypot constant**
> - What: a host or method the honest path never uses.
> - Why / attack vector: a hit is high confidence. Real customers do not call it.
> - Limitation: it only fires if someone touches it. It is not load-bearing.

## Watermark

Class files and jar `.class` entries are rewritten for that license before the session seal. An SRPH body is watermarked before its body is sealed. The mark is not a clear license id and not a `\nSERAPHIM-MARK:` trailer. Each class gains Utf8 constant-pool strings, HMAC slices. A full mark also adds a private static `()V` method that nothing calls, and each ordinary method loads one of those slices, pops it, and then runs the ticket check. That changes method bytecode. A light mark, used on check classes, is the Utf8 slices only. The load and pop do not change a healthy return value when the class actually runs.

Those rewritten bytes are a hand edit of the class file. Nothing in this tree shows that a watermarked class parses with ASM 9.9.1 `ClassReader`. Paper's reflection remapper has thrown `ArrayIndexOutOfBoundsException` and `NegativeArraySizeException` while defining watermarked classes. Those were warnings. The entry log can still print.

The server stores the mark-to-license map. A dumped jar or a pasted class can be matched back to the seat that received it.

> **Measure — Per-license delivery watermark**
> - What: the vault personalizes the artifact for the license at send time.
> - Why / attack vector: a dump from a finished run identifies the colluding seat. Revoke that seat.
> - Limitation: a careful editor can strip marks they find. Multiple independent marks raise that cost. The mark is not encryption.

Check classes can carry a lighter mark. They are less valuable than the product. The product mark is mandatory.

## Signals

Signals ride the real channel, inside stage evidence and heartbeats. There is no second telemetry socket.

| Signal | Typical weight | Reason text |
| --- | --- | --- |
| Honeypot hit | 100 | Bait returns no blob |
| Preloader digest of `Load.class` changed after the first hello | 100 | `preloader checksum mismatch` |
| Bad, skipped, or replayed stage token | 80 | `bad token`, `skipped stage`, or `replayed token` |
| Heartbeat rejected because the license is already invalid | 40 | `heartbeat` |
| Unknown JVM hash | 20, once per license per hash, and only when `KNOWN_JVM_HASHES` is non-empty | `unknown jvm` |
| Country blacklist on a Seraphim route | 0. Noted. Not added to the suspend sum | `country` |
| Debugger sample that is not 0 | 100 | `debugger` |
| Prologue digest mismatch | 100 | `prologue` |
| JDWP listen socket, agent frame, verification off, Linux `TracerPid`, or a bad runtime MAC | 100 | `tamper` |
| JDWP or agent argument without a hard deny | 10, once | `agent` |
| Dump flag | 10, once | `dump` |
| GC flag | 5, once | `gc flag` |
| Missing release blob | 20 | `missing blob` |
| Missed heartbeat lease, with no earlier specific cause | 100 | `heartbeat lease` |
| Seat over limit | Hard gate, not a weight | |
| IP or hardware blacklist | Hard deny, not a weight | |
| Weak hash beside the strong fingerprint | Signal. Not a seat. Not the `Load.class` digest | |

The shipped known-good JVM list is empty, so a hello records no JVM weight. Filling the list is what turns an unknown hash into weight 20. That alone does not deny a seat or suspend. The license is suspended when the summed violation weight is at least 100. A honeypot hit meets that by itself and the bait route returns no blob. Hard denies above stop the session immediately. An argument-only debug signal does not, unless a later specific cause uses it as the revoke reason.

`REVOKE_SCORE` is 100. `LEASE_MS` is 30000. Heartbeats are about every 3 seconds. A later heartbeat lease does not replace an earlier specific cause. The plain-language names above are what a revoke embed uses.

Lifecycle Discord embeds are separate from infractions. `client started` and `protected jar running` are green and titled `Seraphim client started` and `Protected jar running`. A stage message is yellow and titled `Seraphim stage`. `session stopped` is slate and titled `Seraphim session stopped`. A weight that crosses 100 is a red `Seraphim license revoke`. A recorded infraction that does not revoke stays a red `Seraphim infraction`. Stage names are not infractions.

## Responses

- **Allow** — deliver the next payload. A score under 100 stays here.
- **Suspend** — Lukittu `suspended` when the summed weight is at least 100. A later heartbeat then returns `disable`, and the host example unregisters the plugin. There is no separate challenge or flag action in this build.

Flag-and-watch is for a seat that is clearly being studied and is still teaching us which checks they trip. It never means acting on their files.

> **Measure — Graduated score**
> - What: weights accumulate on the license and suspend it at 100.
> - Why / attack vector: one strange JVM hash, weight 20, does not kill a production server.
> - Limitation: the threshold is a constant in this build, not a per-product screen.

## What telemetry is not

Observation of our own licensing flow. It is not a scan of unrelated files, not a screen capture, and not a modification of other plugins. The ceiling in [`00-overview.md`](00-overview.md) applies here in full.

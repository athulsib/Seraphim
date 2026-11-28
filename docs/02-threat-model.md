# 02 - Threat Model

> Part of the **Seraphim v3** design set. Prev: [`01-architecture.md`](01-architecture.md) — Next: [`03-protocol.md`](03-protocol.md).

## Guiding axiom

> The client runs on hardware the attacker owns. Assume every byte of the client is readable, every check is patchable, and every secret that enters the process is eventually extractable. Design so that this is survivable.

## Assets

| Asset | Why it matters |
| --- | --- |
| Product bytecode | What piracy steals. It must be defined to run, so a finished session can dump it. |
| Product key | Decrypts the artifact. Lives in native memory for one session. |
| Server identity key | Authenticates the server on the real channel. |
| License and seat | Who may run, and on how many machines. |
| The Lukittu fork | A compromised control plane defeats every client stage. |

## Assumed attacker capabilities

Profiles P1–P5 are in [`00-overview.md`](00-overview.md). They can:

- Decompile every Java class that was shipped or defined.
- Start the JVM with an agent or JDWP already attached, before any plugin code runs.
- Dump the heap, Metaspace, and the process from outside the JVM. Argument checks do not observe an external reader.
- Run a custom JVM that lies about flags, arguments, and loaded libraries.
- Unpack a native image given time.
- Capture and modify traffic on the path.
- Share a real license or a dump inside a small community.

They are not assumed to:

- Break TLS 1.3, X25519, Ed25519, or AES-256-GCM.
- Forge stage tokens without the server's token-signing key.
- Compromise the control plane. That is an operational problem, tracked in [`04-backend.md`](04-backend.md).

## Primary kill chain

```mermaid
flowchart LR
    A["Buy or borrow a seat"] --> B["Read the preloader"]
    B --> C["Patch the dumb checksum"]
    C --> D["Run inside our loader until a check fails"]
    D --> E["Or let a licensed run finish"]
    E --> F["Dump Metaspace and the native image"]
    F --> G["Watermark identifies the seat"]
    G --> H["Revoke the seat"]
```

Branch D is the window class-by-class delivery and runtime-post exist for. The attacker is still executing our cursor. Check three has not been sent. Runtime-post and the native image have not been sent.

Branch E–F is the end state we accept. `defineClass` retains the class. Disable-attach flags do not stop a startup agent or an external process read. The response is attribution and revocation, not a claim that the bytes were unreadable.

### What the costume buys

The preloader is supposed to look like v2: a local checksum, a license string, a raw-looking dialogue. P3 and a careless P2 patch it and keep going inside our code. That is when signals and withheld stages matter.

A careful P2 who ignores the costume and writes a new client can request later stages with a valid seat. Client checks are not a proof that our classes ran. The server's hard gates are the license, the seat count, the stage token, and the Windows flag.

### What the signed first blob stops

The preloader verifies the bait body before `defineClass` and pins TLS off literal `127.0.0.1`.

- **Paying customer, on-path attacker.** Replacing the first blob fails the signature. A redirect or a different certificate fails the pin. The honest jar does not define the attacker's class.
- **Cracker with a seat.** They can patch the verify out of their own copy, or speak the real protocol directly. That is a custom client with a seat, not a MITM of someone else's jar. The product key is still wrapped only for a measurement that matches the prologue the server sent, and a high-confidence debugger sample does not receive it. A saved digest reported by different code is the same custom client. The watermark names that seat.

An external hypervisor that does not patch the image and hides user-mode debug flags is out of scope. Customers accept that case in the terms of service.

## STRIDE

| Category | Threat | Primary defense | Doc |
| --- | --- | --- | --- |
| Spoofing | Fake server on the real channel | Pin plus signed ephemeral key, inside runtime-pre and native | [`03`](03-protocol.md) |
| Spoofing | Replayed session | Single-use tokens, nonces, seat binding | [`03`](03-protocol.md) |
| Tampering | Patched client check reported as success | Server treats it as a signal. Payloads still follow tokens. | [`04`](04-backend.md) |
| Tampering | Edited real-channel messages | AEAD plus TLS | [`03`](03-protocol.md) |
| Repudiation | Denying a leak | Per-license watermark, audit log | [`10`](10-deception-and-telemetry.md) |
| Information disclosure | Static dump of the jar | Jar contains the preloader only | [`05`](05-preloader.md) |
| Information disclosure | Heap dump of early stages | No product key, no VM maps, no JNI stub yet | [`14`](14-runtimes.md), [`09`](09-key-management.md) |
| Information disclosure | Dump after a successful load | Watermark and revoke. Classes are in Metaspace. | [`10`](10-deception-and-telemetry.md) |
| Denial of service | Auth flood | Rate limits on the Lukittu fork | [`04`](04-backend.md) |
| Elevation | RCE via deserialization | No Java serialization on any hop, including the bait hop | [`03`](03-protocol.md) |

## Measure matrix

| Measure | Attack it taxes | Limitation | Home |
| --- | --- | --- | --- |
| Costume preloader | First-pass static reading, P3 | A careful attacker ignores it. The signature is the real check. | [`05`](05-preloader.md) |
| Signed bait hop | On-path replacement of runtime-pre for an honest jar | A customer who patches the verify out is a custom client. | [`03`](03-protocol.md), [`05`](05-preloader.md) |
| Pinned TLS and signed X25519 on the real channel | MITM of runtime-pre and native | Useless if those stages were swapped before they ran | [`03`](03-protocol.md) |
| HKDF and AEAD | ECB and raw-ECDH failures from v2 | None significant on the real channel | [`03`](03-protocol.md) |
| Single-use stage tokens | Replay, skip, reorder | A custom client with a seat still walks the machine | [`03`](03-protocol.md) |
| No Java serialization | Backend gadget chains, including on the bait hop | None | [`03`](03-protocol.md) |
| Server names the next class | Check catalog shipped in the client | A finished run has defined each class that was sent | [`06`](06-security-stage.md) |
| Runtime-post withheld until checks pass | Bridge and native image present during a failed early check | A custom client can request the stage. A finished run defines the stub. | [`14`](14-runtimes.md) |
| Product key only in native memory | Heap dump of Java stages recovering the product key | Process dump of the native image still can | [`07`](07-native-loader.md), [`09`](09-key-management.md) |
| One in-memory native image | On-disk unpack of a second loader | Live dump, given time | [`07`](07-native-loader.md) |
| Seat limit on the strong fingerprint | Sharing one license widely | A forged fingerprint spends a seat. Staff free seats. | [`08`](08-hwid-and-attestation.md) |
| Weak preloader hash beside the strong one | Patching only the costume checksum | Signal only. Not the seat key, and not the `Load.class` digest. | [`08`](08-hwid-and-attestation.md) |
| Preloader digest of `Load.class` | A later build of the on-disk loader | The first successful hello stores it. A different digest later is weight 100, `preloader checksum mismatch`, before the product jar is sent. | [`03`](03-protocol.md), [`04`](04-backend.md) |
| Windows license flag | Casual native RE on Windows hosts | A VM running Linux receives the Linux image | [`07`](07-native-loader.md) |
| JVM identity signal | Custom dumping JVMs | Panels often cannot read `java.home`. Signal, not a hard fail. | [`08`](08-hwid-and-attestation.md) |
| Geo history | Sudden handoff of a seat | Country on a Seraphim route is weight 0. It is not a hard block. | [`08`](08-hwid-and-attestation.md) |
| IP or hardware blacklist | A listed address or fingerprint | Hard deny. | [`08`](08-hwid-and-attestation.md) |
| Watermark at delivery | Unattributed dumps | A careful editor can still normalize a mark inside a method they already own. Unused pool entries are not the only copy: methods that run cite one. | [`10`](10-deception-and-telemetry.md) |
| Heartbeat sample, missed lease, and the product ticket | A killed heartbeat thread after `defineClass` | A rebuilt artifact can delete the ticket. Silence suspends the seat on the next hello. The ticket stops the methods of the build that was delivered. | [`03`](03-protocol.md), [`07`](07-native-loader.md) |
| Plain streamed class files | Cheap decompilation of checks and runtime-pre | Accepted. The preloader stays readable on purpose. An obfuscator is not a gate. | [`11`](11-tech-stack.md) |
| Isolated class loader | Neighbor plugins walking into the security loader | Startup agents and dumps see every loader | [`01`](01-architecture.md) |

## Residual risk

A debugger attached to an unmodified loader, a swapped first blob, a patched prologue hash, or a heartbeat that stops being clean does not receive the product key, and the seat is scored. A P2 with a P1 seat can still finish one honest run, dump Metaspace and the native image, and rebuild. Seraphim then:

1. Attributes the dump to that seat via the delivery watermark.
2. Revokes the seat. A new seat costs another purchase or another colluding buyer.
3. Leaves them a snapshot of one build. The next release is a new wrap, a new watermark, and a new native image.

Startup agents and external memory reads are in this residual. They are not solved by HotSpot flag writes. Those writes, if they exist, live in the native loader, are version-gated on Java 21 HotSpot, and never turn bytecode verification off.

This residual is why "unbreakable" is a non-goal.

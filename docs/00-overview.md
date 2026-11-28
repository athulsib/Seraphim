# 00 - Overview

> Part of the **Seraphim v3** design set. Start here, then read [`01-architecture.md`](01-architecture.md).

## What Seraphim is

Seraphim is a zero-trust, multi-stage DRM and anti-piracy system for Java software. The first hosts are Paper plugins and plain Java applications. The client is host-agnostic. Host-specific entry points live under `examples/` and are not part of the protection core.

Protection is split across ordered stages. Only the preloader ships inside the plugin jar. Everything after it is delivered by the server for that session.

1. **Preloader (Java, on disk)** — a tiny, intentionally naive bootstrap. Dumb license check, dumb local checksum. It verifies the bait signature, defines the next blob, and stops.
2. **Runtime-pre (Java, streamed)** — the real session: pinned channel, session keys, and a generic class cursor. See [`14-runtimes.md`](14-runtimes.md).
3. **Security checks (Java, streamed one class at a time)** — each class reports one signal. The server names the next class. See [`06-security-stage.md`](06-security-stage.md).
4. **Runtime-post (Java, one streamed class)** — a thin JNI entry, sent only after the check chain succeeds. See [`14-runtimes.md`](14-runtimes.md).
5. **Native image (in memory)** — one SRPH frame. A clear Windows prologue unwraps the product key and decrypts the body. A jar is one `ProductLoader.install`. A single class uses `defineClass`. The Java stub does not decrypt the body. See [`07-native-loader.md`](07-native-loader.md).
6. **Protected classes** — the customer's jar, defined and linked in memory. `ProductLoader` calls `Seraphim-Entry.enable`. It does not construct a Paper `JavaPlugin`. The classes stay loaded while heartbeats succeed.

The control plane is a fork of Lukittu, vendored as a git submodule from [athulsib/lukittu-srph](https://github.com/athulsib/lukittu-srph). Teams, licenses, seats, and the dashboard stay Lukittu's. The stage machine is a new route group on that fork. See [`04-backend.md`](04-backend.md).

## Where bytes are allowed to live

| Zone | What may live there |
| --- | --- |
| On disk, in the shipped jar | The preloader only. No check catalog, no session protocol, no VM internals, no product key. |
| Java heap (streamed, dumpable) | Runtime-pre, check classes, the runtime-post stub, and `K_session`. That key decrypts check classes, the stub, and heartbeats. It does not decrypt the product. Java zeros `K_native` at the split and keeps `K_session` until the heartbeat thread stops. |
| Native memory | HotSpot flag work, the native image, the product key, and plaintext product bytes for the duration of one `ProductLoader.install` or one `defineClass`. |
| Server | Verdicts, seat state, long-term keys, release blobs, watermarks. |

A class that has been `defineClass`'d stays in Metaspace for the life of that loader. A finished licensed run can be dumped. Seraphim's answer is watermark, revoke, and seat binding, plus withholding later stages from a run that dies early.

## Core philosophy

> Everything that runs on the client runs on a machine the attacker fully controls. The client cannot be trusted to tell the truth about itself. Seraphim treats every client-side check as a *signal*. The server is the only authority.

The realistic goal is not "unbreakable." A motivated reverser with a genuine license and a memory dump will eventually read what was defined. The goal is:

- **Raise the cost of cracking above the price of a legitimate license**, especially on the first, underestimated attempt.
- **Withhold later stages** from a run that is still executing our loader and fails a check. The native image and the JNI stub are not in the early blobs.
- **Bind and revoke seats** faster than a leaked license can be reused.
- **Attribute dumps** to the license that produced them.

## Security goals

- **Confidentiality of the artifact on disk** — plaintext product classes are not written to disk. They are decrypted in native memory. A jar is defined by one `ProductLoader.install` call. A single class uses `defineClass`.
- **A product entry after the gates** — `ProductLoader` links the in-memory classes and calls `Seraphim-Entry.enable`. It cannot construct the product as a `JavaPlugin`, because Paper's constructor requires `PluginClassLoader`. `onEnable` does not run, and listeners registered from `onEnable` are not registered. The success signal is the log from `enable`. Heartbeats keep that session up. A failed heartbeat disables the host plugin in memory.
- **Integrity of ordering** — the server issues single-use stage tokens. Skipping a stage does not unlock the next payload.
- **License enforcement** — a license runs on at most `hwidLimit` strong hardware fingerprints. Over the seat count is a hard deny.
- **Early attacker detection** — the preloader looks amateur. Bypassing it is cheap and noisy. Deeper stages are a different system.
- **Fast revocation** — a compromised license is blocked on the server. The next heartbeat disables the running plugin.

## Non-goals

- **Perfect or uncrackable protection.** Not achievable for code that must execute on a hostile host.
- **Offline operation.** A client that cannot reach the control plane does not receive later stages and does not keep running past a missed heartbeat.
- **Server-side feature stripping.** The loaded artifact is the whole product. Value is gated by delivery and heartbeat, not by leaving half the plugin on the server.
- **White-box cryptography.** Session derivation and a pinned identity public key are the plan. White-box schemes are out.
- **A second native loader whose job is to unpack the first.** There is one native image.
- **Obfuscation as a foundation.** Streamed Java is ordinary class files. Reading them is expected. The gates are the signature, the seat, the prologue measurement, and the heartbeat.
- **Hiding the bait signature.** The preloader verifies an Ed25519 signature over the bait body, and pins TLS off loopback, before `defineClass`. A customer who patches that verify out is a custom client. See [`02-threat-model.md`](02-threat-model.md).

## Legal and ethical boundaries

Seraphim must never damage a user's machine, data, or other software. These actions are crimes in most jurisdictions, get the software classified as malware, and create liability for false positives.

**Forbidden**, in every version:

- Destroying, encrypting, or corrupting user files.
- Damaging hardware.
- Installing persistent malware, miners, backdoors, or boot persistence.
- Modifying other software on the host.
- Any punishment beyond the ceiling below.

**Remediation ceiling:**

- Refuse to load, or disable the already-loaded plugin in memory.
- Revoke or suspend the license server-side.
- Log, score, and alert.

v2's self-destruct (encrypt the local jar, delete it, exit) is out. So is every "punish the pirate" idea from the old brainstorm.

## Attacker profiles

The threat is a small, skilled ecosystem, not a casual user.

### P1 — The colluding buyer

A paying customer who leaks an official build, a seat, or a dump. Possession of a valid license is not trust. Seats are limited and revocable.

### P2 — The underground reverse engineer

Works with P1. Capable of decompilation, custom JVMs, startup agents, debuggers, heap and Metaspace dumps, and native unpacking. Deep layers exist to tax this attacker and to identify the seat they used.

### P3 — The opportunist

Runs public tools and follows the first readable check. The preloader is built for this person. They patch the dumb checksum, conclude the system is amateur, and trip later signals while still running our code.

### P4 — The network attacker

MITM, replay, or a fake server. The bait body is Ed25519-signed and TLS is pinned off literal `127.0.0.1`. The real channel, opened by runtime-pre, is pinned TLS plus a signed ephemeral key. A preloader with the verify removed is a custom client. See [`02-threat-model.md`](02-threat-model.md).

### P5 — The malicious host

Root on the machine. Full observation. This is why secrets that matter (the product key, VM maps) stay out of the Java heap, and why a dump is answered with revoke and watermark rather than a claim that the dump is impossible.

## Document map

| Doc | Topic |
| --- | --- |
| [`SETUP.md`](SETUP.md) | Build, control plane, release upload |
| [`00-overview.md`](00-overview.md) | This document |
| [`01-architecture.md`](01-architecture.md) | Components, placement, topology |
| [`02-threat-model.md`](02-threat-model.md) | Kill chain, STRIDE, measure matrix |
| [`03-protocol.md`](03-protocol.md) | Bait hop, real channel, stage tokens |
| [`04-backend.md`](04-backend.md) | Lukittu fork, routes, seats, vault |
| [`05-preloader.md`](05-preloader.md) | On-disk costume |
| [`14-runtimes.md`](14-runtimes.md) | Runtime-pre and runtime-post |
| [`06-security-stage.md`](06-security-stage.md) | Streamed check classes |
| [`07-native-loader.md`](07-native-loader.md) | In-memory native image |
| [`08-hwid-and-attestation.md`](08-hwid-and-attestation.md) | Seats, JVM identity, geo |
| [`09-key-management.md`](09-key-management.md) | Keys, placement, rotation |
| [`10-deception-and-telemetry.md`](10-deception-and-telemetry.md) | Costume, watermarks, scoring |
| [`11-tech-stack.md`](11-tech-stack.md) | Stack and layout |
| [`12-design-patterns.md`](12-design-patterns.md) | Packages and boundaries |
| [`13-roadmap.md`](13-roadmap.md) | Build order |
| [`15-hardening-report.md`](15-hardening-report.md) | Analysis that produced the current gates |

## Documentation convention

Every security measure is a short block:

- **What it is**
- **Why / attack vector prevented**
- **Limitations** — what it does not stop

The matrix lives in [`02-threat-model.md`](02-threat-model.md).

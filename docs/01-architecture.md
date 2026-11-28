# 01 - Architecture

> Part of the **Seraphim v3** design set. Prev: [`00-overview.md`](00-overview.md) — Next: [`02-threat-model.md`](02-threat-model.md).

This document describes the components, where their bytes live, and how a session moves. The wire contract is [`03-protocol.md`](03-protocol.md). The Lukittu integration is [`04-backend.md`](04-backend.md).

## Components

| Component | Language | Shipped in the jar | Trust | Responsibility |
| --- | --- | --- | --- | --- |
| Control plane | TypeScript (Lukittu fork) | No | Trusted | Licenses, seats, stage machine, vault |
| Preloader | Java 21 | Yes | Untrusted | Costume checks. Define the next blob. |
| Runtime-pre | Java 21 | No, streamed | Untrusted | Real handshake. Generic class cursor. |
| Security checks | Java 21 | No, one class at a time | Untrusted | Produce signals. No verdicts. |
| Runtime-post | Java 21 | No, one class after checks | Untrusted | JNI entry only. |
| Native image | C prologue, small JNI stub | No, one in-memory image | Untrusted | Prologue unwraps the product key and decrypts the body. A jar goes to `ProductLoader`. A single class uses `defineClass`. The stub does not decrypt. |
| Protected artifact | Java 21 | No, inside the native image | Untrusted | Defined in memory. `Seraphim-Entry.enable` runs. It is not a `JavaPlugin`. |
| Host examples | Java 21 | Yes, as the plugin shell | Untrusted | Paper or generic entry. Calls the preloader. |

## Repository layout

Greenfield. The existing v2 loader and any partial v3 client tree are not the structure to extend.

```text
preloader/                         flat v2-shaped sources, the only protection code on disk
runtimes/pre-security/             com.seraphim.runtime.pre.*
runtimes/post-security/            com.seraphim.runtime.post.NativeEntry
security/                          com.seraphim.security.checks.*
native-prologue/                   Windows PE prologue, bcrypt.dll and kernel32.dll
native-stub/                       JNI stub. Does not decrypt and does not speak HTTP
protocol/                          schemas and conformance tests
examples/paper-plugin/             Paper entry
examples/generic-app/              plain Java entry
tooling/                           paper smoke pipeline and release helpers
control-plane/                     git submodule -> github.com/athulsib/lukittu-srph
```

The preloader's Java packages stay flat and look like the v2 loader (`me.athishh.seraphim`). Enterprise packaging starts at runtime-pre. Streamed class names stay the names the server and the JNI call look up. There is no Java obfuscator. See [`12-design-patterns.md`](12-design-patterns.md).

## Topology

```mermaid
flowchart TD
    subgraph disk [On disk in the plugin jar]
        Preloader["Preloader"]
        Example["examples: Paper or generic"]
        Example --> Preloader
    end
    subgraph heap [Java heap, streamed]
        Pre["runtime-pre"]
        Checks["security checks, one class"]
        Post["runtime-post NativeEntry"]
        Pre --> Checks --> Post
    end
    subgraph native [Native memory]
        Native["native loader"]
        Artifact["product classes"]
        Native --> Artifact
    end
    subgraph server [Lukittu fork, trusted]
        Gateway["Seraphim routes"]
        Seats["teams, licenses, hwidLimit"]
        Vault["vault"]
        Gateway --> Seats
        Gateway --> Vault
    end
    Preloader -->|bait hop, unsigned blob| Gateway
    Pre -->|pinned session| Gateway
    Post --> Native
    Native -->|POST /seraphim/native, loopback| Gateway
```

## Session, happy path

```mermaid
sequenceDiagram
    participant E as Host example
    participant P as Preloader
    participant R as runtime-pre
    participant S as Server
    participant N as Native loader
    E->>P: enable
    P->>P: dumb license check, dumb checksum
    P->>S: bait dialogue
    S-->>P: signed runtime-pre blob
    P->>R: defineClass and call entry
    R->>S: real handshake, strong HWID, seat check
    loop one check class
        S-->>R: next class name and ciphertext
        R->>R: define, run, collect signal
        R->>S: stage token plus signal
    end
    S-->>R: runtime-post class
    R->>R: define NativeEntry, load the stub
    S-->>R: SRPH image, body sealed for K_native
    R->>N: pass the bytes to enter, without opening them
    N->>S: native hello
    N->>N: unwrap K_native, decrypt the body, install the jar or define one class, wipe
    R->>S: first heartbeat, then a daemon thread
    loop while licensed
        R->>S: heartbeat
        S-->>R: continue or disable
    end
```

The preloader verifies the Ed25519 signature on the bait body, and pins TLS off literal `127.0.0.1`, before `defineClass`. Runtime-pre then opens the real channel. A swapped runtime-pre never has to run our checks, and a preloader with the verify patched out is that same custom client. The server still requires a live license and a free seat before it releases later payloads. See [`02-threat-model.md`](02-threat-model.md) and [`05-preloader.md`](05-preloader.md).

## Two class loaders

- **Isolated loader** — parent is the platform loader only as far as the JDK requires. Holds runtime-pre, check classes, and runtime-post. Plugin code and other plugins are not given a reference to it.
- **Product loader** — `ProductLoader`, a normal `ClassLoader`. Native code calls `install` for a jar or `defineClass` for one class. The loader then calls `Seraphim-Entry.enable`. Paper does not treat this loader as a plugin loader. A class that extends `JavaPlugin` cannot be constructed here.

A startup agent or a process dump sees both. The split stops a neighboring plugin from enumerating the security loader by walking a parent reference it was handed.

## Trust boundaries

- **Preloader to server (bait hop).** Ed25519 over the body, TLS pinned off literal `127.0.0.1`, redirects off. A bad signature is not defined. A patched verify is a custom client.
- **Runtime-pre to server.** Pinned TLS 1.3, authenticated X25519, AEAD, single-use tokens. This is the real channel.
- **Prologue to server.** A separate X25519 on `POST /seraphim/native`, authenticated by the NativeDelivery token and `K_id`. The prologue speaks cleartext HTTP only to literal `127.0.0.1`. Runtime-pre forwards that POST to the team URL when the endpoint is not already loopback. The product key travels only on that reply.
- **Inside the client.** No boundary is assumed to hold. Mutual verification is a signal. The server compares it to release records.

## What each stage is forbidden to contain

| Stage | Forbidden contents |
| --- | --- |
| Preloader | Check catalog, CBOR stack, OSHI, Bouncy Castle, pinning essay, HotSpot layouts, JNI, product key |
| Runtime-pre | HotSpot layouts, native mapping, JNI entry, product key, hardcoded check list |
| Security classes | Verdicts, keys, JNI, VM struct maps |
| Runtime-post | Anything beyond the JNI entry and the buffer handoff |
| Native loader | Code that writes plaintext to disk, code that touches another process, bytecode-verification tampering |

## Deployment

- **Control plane** — the Lukittu fork. Next.js app, Discord bot, PostgreSQL, Redis. Seraphim routes sit beside Lukittu's existing verify and heartbeat routes.
- **CDN** — the public plugin jar, which contains the example shell and the preloader. No later stage is published there.
- **CI** — builds the modules and hashes outputs. Streamed jars are plain Java 21 class files.

## Why this shape

- The on-disk surface is a costume. A leaked jar does not contain the check list or the native image.
- A run that is still executing our loader and fails a check never receives runtime-post or the native image.
- The product key and the VM maps are not Java bytecode, so a heap dump of the early stages does not include them.
- After a successful load, `enable` has run. Heartbeats are what keep the host plugin enabled. The product is not a Paper plugin, so Bukkit `onEnable` is not that signal.
- Lukittu already has teams, seats, verify, and heartbeat. Seraphim adds the stage machine instead of replacing the licensing product.

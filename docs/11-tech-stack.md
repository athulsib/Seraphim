# 11 - Tech Stack

> Part of the **Seraphim v3** design set. Prev: [`10-deception-and-telemetry.md`](10-deception-and-telemetry.md) — Next: [`12-design-patterns.md`](12-design-patterns.md).

Class files target Java 21. The Paper proof runs on Java 25. The control plane is the Lukittu fork. Streamed jars are plain class files. There is no Java obfuscator.

## Layout

```text
preloader/                  Java 21, JDK only, flat packages
runtimes/pre-security/      Java 21
runtimes/post-security/     Java 21, one class
security/                   Java 21, one package per check group
native-prologue/           C, Windows PE, bcrypt.dll and kernel32.dll
native-stub/               small JNI library, no decrypt and no HTTP
protocol/                   schema source and test vectors
examples/paper-plugin/      Paper JavaPlugin
examples/generic-app/       plain main
tooling/paper-smoke/        local Paper proof
control-plane/              submodule github.com/athulsib/lukittu-srph
```

Gradle multi-project for the Java modules. The preloader's jar is what examples shade into the public plugin. Runtime-pre, each check, and runtime-post publish separate jars that CI uploads as blobs. They are not shaded into the public plugin.

## Control plane

| Concern | Choice |
| --- | --- |
| Codebase | Lukittu fork, pnpm workspace: `apps/web`, `apps/bot`, `packages/shared` |
| App | Next.js, as the fork already is |
| Data | PostgreSQL via Prisma in `@lukittu/shared`, Redis for live sessions |
| Validation | The fork's existing schema style for JSON, plus a strict decoder for the bait hop and CBOR for the real channel |
| Crypto | `node:crypto` for X25519, Ed25519, HKDF-SHA256, AES-256-GCM |
| License | AGPL-3.0. The running fork's source is offered to users of the service. The loader is a separate program. |

Node version follows the fork: Node 22 or newer, and pnpm 11 or newer, as `control-plane/package.json` requires. Do not stand up a parallel Fastify service.

## Preloader

| Concern | Choice |
| --- | --- |
| JDK | 21 |
| Libraries | None beyond the JDK |
| Crypto on the bait hop | JDK Ed25519 verify, and a TLS SPKI pin off literal `127.0.0.1` |
| Obfuscation | None. The costume stays readable |

## Runtime-pre, checks, runtime-post

| Concern | Choice |
| --- | --- |
| JDK | 21 |
| Crypto | JDK SunEC and JCA: X25519, Ed25519, HKDF, AES-GCM |
| CBOR | Hand-rolled codec in runtime-pre |
| HWID | OSHI and JNA, runtime-pre only |
| TLS | JSSE, custom `TrustManager` that pins SPKI |
| Obfuscation | None. Entry names, `Check` methods, and `NativeEntry`'s JNI names stay as written |

Those names are a contract the server and the stub look up. Rewriting them does not change who receives the bytes. Checks stay one class at a time. The product body is a jar of at most 16MB, watermarked per class and defined in memory. Upload allows that native image, runtime-pre, and an artifact up to 16MB plus 256KB. A check class and the runtime-post jar stay at 1MB. The runtime-post jar is exactly `NativeEntry` and `stub/windows-x86_64.dll`. The preloader stays readable on purpose. The prologue is not rewritten either.

> **Measure — Plain streamed class files**
> - What: `security`, `runtimes/pre-security`, `runtimes/post-security`, and the sample classes are compiled to Java 21 bytecode and shipped as-is.
> - Why / attack vector: a decompiler reads them. The gates that matter are the signature, the seat, the prologue measurement, and the heartbeat, which do not depend on the class file being hard to read.
> - Limitation: a customer who already received a class can read it. That is the dump residual in [`02-threat-model.md`](02-threat-model.md).

## Native image

| Concern | Choice |
| --- | --- |
| Prologue | C, a Windows PE. Imports `bcrypt.dll` and `kernel32.dll` |
| Crypto in the prologue | X25519, Ed25519 verify, HKDF-SHA256, AES-256-GCM. No second cipher |
| HTTP | Cleartext to literal `127.0.0.1` only. Status HTTP/1.0 or HTTP/1.1 200, body 192 bytes |
| Stub | JNI `enter`. Maps the prologue in memory. Does not decrypt and does not speak HTTP |
| On disk | The stub DLL only, after the checks, because `System.load` needs a path. The image is not written |
| Windows blob | Sent only when license metadata `seraphim.windowsAllowed` is `true` |

## Protocol shared code

`protocol/` holds the conformance test and the vectors. The shipped codecs are hand-rolled in the Lukittu fork and in runtime-pre. There is no generated Rust protocol crate. The bait hop is a text fixture in that same suite, not CBOR.

## CI

```mermaid
flowchart LR
    Src["module sources"] --> Build["Java 21, prologue, stub"]
    Build --> Hash["hash each blob"]
    Hash --> Upload["SeraphimBlob rows, BYTEA at rest"]
```

The jars are the compiler output. There is no obfuscation pass.

- Pinned dependency versions.
- The public plugin artifact contains `examples` plus `preloader` only.
- Hashes in the release row are what verifiers compare against.
- Fork CI stays the Lukittu pipeline. Seraphim client CI lives in this repo and pushes blobs through the dashboard or an operator upload script. It does not commit blobs into git.

## Why these choices

- Lukittu already implements teams, seats, verify, and heartbeat. Rebuilding that inside a new server would fork the product twice.
- JDK crypto on Java 21 covers the real-channel primitives without shading Bouncy Castle into a streamed jar.
- JNI method names stay the names the stub exports. The class files are not renamed.
- One prologue and a tiny JNI stub keep the product key out of Java. The prologue wipes its own buffers.

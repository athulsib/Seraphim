# 05 - Preloader

> Part of the **Seraphim v3** design set. Prev: [`04-backend.md`](04-backend.md) — Next: [`14-runtimes.md`](14-runtimes.md).

The preloader is the only protection code that ships inside the plugin jar. It is supposed to look like the v2 loader: small, local, and easy to patch. A reverser who stops at the checksum should feel finished.

## Design goals

- Almost nothing of value is in this jar. No check catalog, no real handshake, no native stub, no product.
- The visible checks are local and dumb. Patching them is the bait.
- The one real action is: talk the bait hop, verify the Ed25519 signature and the TLS pin, define the body, call a fixed entry, return. A bad signature does not define. The public jar still has no X25519 handshake.
- It does not decide whether the license is valid. The server does, later, inside runtime-pre.

## What a reader should see

Source package: `me.athishh.seraphim`, flat, a handful of classes. Names can look like v2 (`Load`, a checksum helper, a license helper). This package is exempt from the enterprise layout in [`12-design-patterns.md`](12-design-patterns.md).

Behavior a decompiler should find quickly:

- A license string read from a file or plugin config, compared in an obvious way.
- A checksum of the running jar, compared to a hardcoded hex string.
- A short network dialogue that looks like "send READY, send checksum, read bytes."
- A class defined from those bytes and an entry method invoked.

The local comparisons do not gate the network call. A patched checksum still gets a blob. The server records the mismatch as a signal once runtime-pre reports the weak hash. If the process never reaches runtime-pre, the only evidence is whatever the bait parser logged, which is not trusted.

> **Measure — Readable costume**
> - What: the on-disk loader shows a local checksum and a local license check, and then defines a blob.
> - Why / attack vector: P3 and a careless P2 patch the check, underestimate the system, and continue inside our cursor. That is the window in [`02-threat-model.md`](02-threat-model.md).
> - Limitation: a careful attacker skips the costume. Heavy obfuscation would also ruin it, so this module stays readable.

## What it does

```mermaid
sequenceDiagram
    participant E as Host example
    participant P as Preloader
    participant S as Server
    E->>P: start
    P->>P: read license, compute dumb checksum
    P->>S: bait lines
    S-->>P: length, body, Ed25519 signature
    P->>P: verify signature and TLS pin, defineClass, call entry
```

1. The host example (`examples/paper-plugin` or `examples/generic-app`) calls one method. The preloader does not import Paper.
2. It reads the license and computes the weak checksum. Both are sent as bait lines. The request is `POST` to `endpoint + "/seraphim/bait?productId=" + product`. `product` is the product UUID. The license string is the Lukittu five-by-five key. The preloader does not enforce either shape.
3. It reads a length-prefixed body and a 64-byte Ed25519 signature over that body.
4. It verifies the signature with the pinned identity key. For any host other than literal `127.0.0.1` it also pins the TLS SPKI and refuses a redirect. A bad signature, a bad pin, or a redirect is a failed load. It then defines the class and calls the runtime-pre entry.
5. On any failure it tells the example to stop. It does not delete files, encrypt the jar, or exit by destroying data.

The weak checksum is a hash of the preloader classes in the style of v2: a single digest, locally compared to a constant for show. The algorithm can be MD5 or a truncated SHA. It is not the seat key. Runtime-pre repeats the value as `weak_hash` on the real handshake.

## Explicit absences

- No X25519 handshake and no CBOR library. The bait verify is Ed25519 over the body, plus a TLS pin off loopback.
- No Bouncy Castle, no OSHI, no JNA.
- No `ObjectInputStream` or `ObjectOutputStream`.
- No system properties used as a secret channel.
- No JNI, no `Unsafe`, no flag names.
- No list of later checks.
- No control-flow flattening. The costume stays readable. The signature check is supposed to be visible.

> **Measure — Signed first blob**
> - What: the bytes after the bait dialogue are defined only after the Ed25519 signature and the TLS pin succeed.
> - Why / attack vector: an on-path replacement cannot choose the class an honest `Load` defines.
> - Limitation: the verify is patchable. A customer who removes it is the custom-client case in [`02-threat-model.md`](02-threat-model.md). The checksum line is still costume.

## Host examples

`examples/paper-plugin` is a Paper `JavaPlugin`. `examples/generic-app` is a `main`. Both:

- Locate the license the way that host already configures plugins.
- Call the preloader.
- Provide a class-definition hook the preloader can use without importing the host API. A ten-line callback in the example is enough.
- On `disable` from a later heartbeat, unregister their listeners or stop their loop. The Paper sample logs `seraphim sample enabling` when it starts and `seraphim sample stopping` when a heartbeat disables it, then unregisters its listeners. It does not log the license key. The preloader does not know how Paper disables a plugin.

The examples ship in the jar next to the preloader. They are allowed to look like ordinary plugin glue. They are not a second protection layer. The protected product is a different jar, delivered later and defined by `ProductLoader`. That product is not this `JavaPlugin`. See [`07-native-loader.md`](07-native-loader.md).

## Obfuscation

Leave it readable. A heavily obfuscated checksum is a tell, and there is no obfuscator in the build. Streamed modules are plain class files for the same reason the JNI names have to stay stable. See [`11-tech-stack.md`](11-tech-stack.md).

## Failure behavior

Network errors, short reads, and define failures stop the plugin through the example's callback. The message to the operator can be a single plain sentence. It must not describe later stages.

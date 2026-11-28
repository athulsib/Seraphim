# 09 - Key Management

> Part of the **Seraphim v3** design set. Prev: [`08-hwid-and-attestation.md`](08-hwid-and-attestation.md) — Next: [`10-deception-and-telemetry.md`](10-deception-and-telemetry.md).

Secrets stay on the server until a session needs them, and then only in the component that must use them. White-box cryptography is not part of this design. There is no embedded symmetric product key to hide inside a cipher implementation.

## Rules

1. The server holds long-term keys.
2. Raw key-agreement output is never a cipher key. HKDF separates contexts.
3. The product key does not enter the Java heap.
4. Check-class keys may enter the Java heap. `K_session` stays there until the heartbeat thread stops, because heartbeats decrypt with it. Java zeros `K_native` at the split.
5. Nothing secret is stored in system properties, environment variables, or static fields.

## Hierarchy

```mermaid
flowchart TD
    Kid["K_id Ed25519 identity"] -->|signs transcript| Hello["ServerHello"]
    Ktoken["K_token Ed25519, server only"] -->|signs| Tokens["stage tokens"]
    Keph["ephemeral X25519"] --> Secret["shared secret"]
    Secret -->|HKDF context java| Ksession["K_session"]
    Secret -->|HKDF context native| Knative["K_native"]
    Krel["per-release wrap key"] -->|re-wrapped| Payloads["blobs at rest"]
```

| Key | Where the private or symmetric bytes live | Lifetime |
| --- | --- | --- |
| `K_id` | Server, from the process environment when it is set. Public half pinned in runtime-pre and passed into the prologue. The bytes shipped in the build are a development placeholder unless `/seraphim-identity.pin` is exactly 32 bytes. That file is not left in the source tree. A private key is not committed. | Long. Rotated only with a new pin in those two builds. |
| `K_token` | Server only. | Rotated on a schedule. Clients never see it. |
| Ephemeral X25519 | Both sides of one handshake. | One handshake. |
| `K_session` | Runtime-pre heap, wiped when the heartbeat thread stops. | One session, through heartbeats. |
| `K_native` | Server memory, then the prologue after its own handshake. Java's copy is zeros. | One session. The prologue wipes it after `defineClass`. |
| Release wrap key | Vault. | One release. |

`K_session` decrypts check classes, `NativeEntry`, and heartbeats. `K_native` decrypts the SRPH body. The Java stub only forwards those ciphertext bytes. Using one key for both would put the product key in the Java heap. HKDF-SHA256 separates them: salt `nonceC || nonceS`, info `seraphim-java-v3` and `seraphim-native-v3`. The prologue's handshake is its own X25519. The server wraps the existing `K_native` under a new HKDF, salt `ephC || ephS || nonceS`, same native info string. It does not reuse `K_session`.

> **Measure — Split session contexts**
> - What: Java and native derive different AEAD keys, and the product is wrapped only for the native key.
> - Why / attack vector: a dump of runtime-pre's holder decrypts checks, not the plugin.
> - Limitation: during `defineClass` the plaintext class bytes cross into Java for that call. Metaspace keeps the result.

> **Measure — Pinned identity key**
> - What: runtime-pre and the native image verify Ed25519 signatures against a pinned public key.
> - Why / attack vector: a fake server on the real channel cannot sign the transcript.
> - Limitation: the preloader does not pin anything. Replacing runtime-pre avoids the check. If `K_id` leaks, both builds need a new pin.

## System properties

v2 placed session material where every class in the JVM could read it. That is forbidden.

Holders are instance objects. Runtime-pre passes the token into `NativeEntry` as an argument. `NativeEntry` passes it into the JNI call. Java zeros `K_native` at the split and keeps `K_session` so the heartbeat thread can decrypt. `K_session` is wiped on `disable`, on `Terminal` or `Revoked`, on a null token, or when the walk throws. It cannot unwrap the product.

> **Measure — No global secret namespace**
> - What: secrets are arguments and instance fields, then explicitly wiped.
> - Why / attack vector: other plugins and diagnostic tools that dump system properties do not receive the key.
> - Limitation: a heap dump still finds live objects. Lifetime is the mitigation.

## At rest and in transit

- Release blobs are encrypted under `SERAPHIM_WRAP_KEY`. The value must be at least 32 characters. The server hashes it. A missing value throws when the Seraphim module loads. There is no built-in key.
- `SERAPHIM_ED25519_PKCS8` / `SPKI` and `SERAPHIM_TOKEN_PKCS8` / `SPKI` are required base64 DER. The module does not mint a pair at startup.
- Delivery re-wraps one blob for `K_session` or `K_native`.
- Two sessions do not receive the same ciphertext.
- The artifact is watermarked for the license before the session wrap. See [`10-deception-and-telemetry.md`](10-deception-and-telemetry.md).
- Logs, traces, and exception strings do not contain key material or license keys. License lookup uses a hash.

## Rotation

| Key | Policy |
| --- | --- |
| `K_id` | Rare. Overlap window where runtime-pre and native accept the old and new public keys, then the old pin is removed. |
| `K_token` | Scheduled. Server only. |
| Ephemeral keys | Every handshake. |
| `K_session`, `K_native` | Every session. |
| Release wrap key | Every release, so a leaked wrap does not open the next build. |

## Zeroization

- The prologue wipes its scalars and the decrypted body after `defineClass`, or on failure.
- Java best-effort: overwrite the array that held check-class plaintext, the image bytes passed to `enter`, and the `K_session` bytes when the heartbeat thread stops. The JVM may have copied them. Do not document this as reliable erasure.
- The defined product class remains in Metaspace. Wiping the buffer does not unload it.

## What was rejected

White-box constructions, embedded symmetric keys in the preloader, and storing the session key in `System.setProperty`. Public key pins are obfuscated only by not being a single contiguous literal. The math is the control.

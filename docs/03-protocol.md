# 03 - Protocol

> Part of the **Seraphim v3** design set. Prev: [`02-threat-model.md`](02-threat-model.md) — Next: [`04-backend.md`](04-backend.md).

Two hops exist. The bait hop is what the preloader speaks. The real channel is what runtime-pre and the native loader speak. They are not the same protocol wearing two names.

## Design rules

1. The server is the authority. Clients submit evidence. The server decides whether to release the next payload.
2. No hop uses Java serialization. The bait hop included. `ObjectInputStream` is forbidden on the server and in the preloader.
3. The preloader verifies an Ed25519 signature over the bait body before `defineClass`, and pins TLS for any host other than literal `127.0.0.1`. It does not speak the X25519 handshake.
4. The real channel authenticates the server, derives session keys, and chains single-use tokens.
5. The product key is never a field on a Java-visible message. The prologue unwraps it on its own hello. Java zeros `K_native` at the split.
6. A loaded product keeps running only while heartbeats are accepted. Each heartbeat's AEAD body carries the prologue file hash and a fresh debug sample. A mismatch or a dirty sample suspends the seat. A Running session with no accepted heartbeat for 30 seconds is a missed lease: the next hello for that license suspends the seat, and a heartbeat that arrives after the lease also suspends it. The product methods themselves check a short-lived ticket the heartbeat refreshes. A stale ticket returns without doing the method's work.

## Bait hop

Spoken only by the preloader. It is supposed to look like the v2 loader: a short text dialogue and then some bytes.

Shape, logically:

```text
client -> server:  a line that a casual reader reads as READY
client -> server:  a line that a casual reader reads as a checksum and a license
server -> client:  uint32 length, then that many bytes, then a 64-byte Ed25519 signature over those bytes
```

Parsing rules:

- Split on structure the server defines. Treat every field as data. Reject oversized lengths. The frame length is exactly 4 + body + 64.
- Never `readObject`.
- The preloader verifies the signature with the pinned identity key, then defines the body and calls a fixed entry. A bad signature is a failed load.
- Redirects are off. Any host other than literal `127.0.0.1` must be HTTPS and must match the TLS SPKI pin. Loopback HTTP is the dev exception.
- The request still looks like READY, a checksum, and a license. That costume is not the check.

The server may answer the bait dialogue with a well-formed blob even when the license is bad, or with a short terminal blob that only displays a failure. It must not use the status line as an oracle that distinguishes "bad checksum" from "bad license" in a way v2 did not. Prefer one boring failure. The real seat decision happens on the real channel, after runtime-pre speaks.

> **Measure — Signed bait hop**
> - What: a dumb-looking dialogue whose body is Ed25519-signed. The preloader verifies that signature, and pins TLS off loopback, before `defineClass`.
> - Why / attack vector: an on-path attacker cannot choose the class an honest `Load` defines.
> - Limitation: the verify is visible and patchable. A customer who removes it is the custom-client case in [`02-threat-model.md`](02-threat-model.md). The checksum line is costume, not the check.

## Real channel

Used by runtime-pre and, separately, by the native loader.

- TLS 1.3 only, except literal host `127.0.0.1`, which may use cleartext HTTP. Any other host is HTTPS. Redirects are off.
- SPKI pin inside every stage that speaks TLS, including the preloader. The identity resource is `/seraphim-identity.pin` and the TLS resource is `/seraphim-tls.pin`. Each is used only when it is exactly 32 bytes. Those resources are not left in the source tree. A private key is not committed.
- Framing: `uint32` big-endian length, then CBOR, on the existing Lukittu HTTP routes. There is no second server.
- Hello is clear CBOR inside that TLS session, or inside loopback HTTP. After the handshake, stage and heartbeat bodies are AEAD. A clear stage response is accepted only when it is `Terminal` and `disable`.

### Primitives

| Purpose | Primitive |
| --- | --- |
| Key agreement | X25519, ephemeral on both sides |
| Server authentication | Ed25519 over the server ephemeral key and the transcript |
| Derivation | HKDF-SHA256. Salt is `nonceC \|\| nonceS`. Info is `seraphim-java-v3` for `K_session` and `seraphim-native-v3` for `K_native` |
| AEAD | AES-256-GCM. Wire bytes are nonce (12) \|\| ciphertext \|\| tag (16) |
| Tokens | Ed25519, server key `K_token` |
| Hashing | SHA-256 for fingerprints and release checksums |
| Randomness | OS CSPRNG |

The pinned key is the public half of `K_id`. It is not a secret. It lives inside runtime-pre and the native image, reconstructed at use so it is not a greppable literal. Hiding it is a speed bump. The signature check is the control.

> **Measure — Authenticated handshake on the real channel**
> - What: X25519 plus an Ed25519 signature over the transcript, verified against the pinned identity key.
> - Why / attack vector: a fake server cannot complete the handshake with runtime-pre or native unless it holds `K_id`.
> - Limitation: if those components were replaced before they ran, they will not perform this check. The bait hop verifies the body signature. It does not perform this X25519 transcript check.

> **Measure — HKDF and AEAD**
> - What: the raw X25519 secret is never used as a cipher key. Directional keys are HKDF outputs. A stage or heartbeat record uses the request token's counter as 8-byte big-endian associated data. The reply is sealed with that same request counter, not the counter after the session increments. The native image body is sealed with `K_native` and no associated data.
> - Why / attack vector: replaces v2's `sharedSecret[0..16]` and `Cipher.getInstance("AES")` (ECB).
> - Limitation: none significant, provided nonces are unique.

### Keys, summary

Full treatment in [`09-key-management.md`](09-key-management.md).

- `K_id` — long-term Ed25519 identity. Public half pinned in runtime-pre and native.
- `K_token` — server-only Ed25519 key for stage tokens.
- `K_session` — HKDF output for the Java real channel. Decrypts check classes, the runtime-post class, and heartbeats. It stays on the Java heap until the heartbeat thread stops. It cannot open a `K_native` wrap.
- `K_native` — a separate HKDF context. Seals the native image body and would seal an artifact blob. Java derives it and immediately zeros that copy. The prologue unwraps the server's copy.

### Handshake

```mermaid
sequenceDiagram
    participant C as runtime-pre
    participant S as Server
    Note over C,S: TLS 1.3, SPKI pinned
    C->>S: ClientHello ver, eph_pub_c, nonce_c, license, team, strong_hwid, weak_hash, os
    S->>S: license, seat, windows flag
    S->>C: ServerHello eph_pub_s, nonce_s, sig, token T1
    C->>C: verify sig, derive K_session
```

Transcript is a hash of the handshake fields so far. A failed license or a full seat still completes a well-formed handshake that ends in `Terminal` and carries no usable token. The error string is generic.

`os` is evidence. The server, not the client, decides whether a Windows native image may be released. The team id on these routes is a UUID. The plugin `product` value is the product UUID. The license key is five groups of five characters from `A-Z` and `0-9`. Hello and heartbeat inherit those checks from Lukittu verify and heartbeat. A failed license or a full seat still returns a signed `ServerHello` with `token` null.

`preloader_sha256` is the SHA-256 of `me/athishh/seraphim/Load.class`. The first successful hello stores it on the release. Operators do not type that value in. A later hello with a different digest is `Revoked`, reason `preloader checksum mismatch`, weight 100, and the reply has no class payload. That happens before the product jar is delivered. A later missed heartbeat does not replace that cause. A `Running` session that misses its heartbeat, with no earlier specific cause, is `heartbeat lease`.

## Stage tokens

A token is an Ed25519-signed structure:

```text
session_id, stage, counter, nonce, hwid_fingerprint, exp
```

- One token authorizes one request at one stage.
- The server checks the signature, the live session, the expected stage, the next counter, an unseen nonce, the seat fingerprint, and expiry.
- A valid request returns the next token and, when the state says so, the next payload.
- Replay, skip, expiry, or a mismatched fingerprint moves the session to `Terminal` and records a violation.

> **Measure — Single-use stage tokens**
> - What: server-signed tokens bound to session, stage, counter, nonce, seat, and expiry.
> - Why / attack vector: a captured request cannot be replayed, and a client cannot jump to the artifact state.
> - Limitation: a custom client that holds a live seat can walk the states in order. Tokens in memory are stealable for their TTL. The TTL is short.

## Session state machine

Lives in Redis on the Lukittu fork. PostgreSQL keeps the audit row.

```mermaid
stateDiagram-v2
    [*] --> Bait
    Bait --> RuntimePre: blob delivered
    RuntimePre --> SecurityStreaming: handshake ok, seat ok
    SecurityStreaming --> SecurityStreaming: one class consumed
    SecurityStreaming --> RuntimePost: check chain complete
    RuntimePost --> NativeDelivery: NativeEntry delivered
    NativeDelivery --> MutualVerify: native image delivered
    MutualVerify --> ArtifactDelivery: evidence accepted
    ArtifactDelivery --> Running: full artifact delivered
    Running --> Running: heartbeat ok
    NativeDelivery --> Running: first heartbeat after native hello
    Running --> Revoked: heartbeat failed or score
    Bait --> Terminal: malformed
    RuntimePre --> Terminal: bad license or seats exhausted
    SecurityStreaming --> Terminal: bad token
    MutualVerify --> Terminal: hard mismatch
    Terminal --> [*]
    Revoked --> [*]
```

Illegal transitions fail because the token's stage and counter do not match the stored session. `Terminal` and `Revoked` stick.

`/stage` walks that order one step at a time. The client that ships does not send `MutualVerify` or `ArtifactDelivery`. The product class is the body of the SRPH image delivered at `NativeDelivery`. The prologue's native hello stays on `NativeDelivery`: it checks the token, records the nonce, and does not increment the counter, issue a token, or wipe `K_native`. The route then saves the live session, because the session was unpacked into a new object. The first valid heartbeat that presents that same token is accepted once, moves the session to `Running`, increments the counter, and issues a `Running` token. A heartbeat before that native hello is terminal. Replaying the `NativeDelivery` token after `Running` is terminal. Later heartbeats use `Running` tokens.

The server chooses the next security class and sends its name. The client never sends a menu of checks.

## Message shapes

CBOR on the wire. JSON here is for reading.

```jsonc
// ClientHello, runtime-pre -> server
{
  "type": "client_hello",
  "ver": 3,
  "team_id": "uuid",
  "product_id": "uuid",
  "license_key": "string",
  "eph_pub_c": "x25519",
  "nonce_c": "32 bytes",
  "strong_hwid": "fingerprint",
  "weak_hash": "hex",
  "os": "linux | windows",
  "jvm": { "vendor": "", "version": "", "hash": "" },
  "preloader_sha256": "optional. 64 hex characters. SHA-256 of Load.class"
}
```

```jsonc
// ServerHello
{
  "type": "server_hello",
  "eph_pub_s": "x25519",
  "nonce_s": "32 bytes",
  "sig": "ed25519 over transcript",
  "token": "T1 or null",
  "state": "SecurityStreaming | Terminal"
}
```

```jsonc
// StageRequest
{
  "type": "stage_request",
  "token": "current",
  "stage": "SecurityStreaming | RuntimePost | NativeDelivery | MutualVerify | ArtifactDelivery | Running",
  "evidence": { }
}
```

```jsonc
// StageResponse
{
  "type": "stage_response",
  "next_token": "or null",
  "class_name": "present only for a java class payload",
  "payload": "ciphertext or null",
  "state": "next state or Terminal or Revoked",
  "directive": "continue | disable"
}
```

`class_name` is how the cursor stays generic. Unknown fields are rejected. Sizes are bounded. Enums are closed.

`NativeDelivery` is a normal stage response. If the catalog plaintext is an SRPH frame, the server seals only the body with `K_native` and no associated data, leaves the header and prologue clear, and writes the new body length. The Java cursor does not open those bytes. It passes them to `enter`. The prologue then `POST`s `{team prefix}/seraphim/native`.

That request is `NHLO`, the prologue's X25519 public key, the `NativeDelivery` token, and, from the shipped prologue, the SHA-256 of the prologue file bytes plus a one-byte debug sample. The signature covers that measurement when it is present. The response is HTTP/1.0 or HTTP/1.1 200 with a 192-byte body. The prologue matches `Content-Length: 192` without caring about letter case. Failure is 192 zero bytes, still with status 200. Success is `NRES`, the server ephemeral, a nonce, an Ed25519 signature, and `K_native` sealed under HKDF of the new shared secret. That HKDF salt is `ephC || ephS || nonceS` and the info is `seraphim-native-v3`. The prologue speaks this only to literal `http://127.0.0.1`. It imports `bcrypt.dll` and `kernel32.dll` and does not implement TLS. When the configured team URL is not already that address, runtime-pre accepts the prologue on `127.0.0.1` and forwards the body to the team URL on the pinned channel.

## Heartbeat

The first heartbeat is synchronous, inside the handoff, and it is the one that moves `NativeDelivery` to `Running`. If that answer is `continue`, a daemon thread named `seraphim-heartbeat` sleeps 3000ms and then heartbeats again. The body is AEAD under `K_session` and carries the token. Lukittu's existing heartbeat semantics (license still valid) apply as well. A successful heartbeat also writes the session row, so the dashboard state moves. See [`04-backend.md`](04-backend.md).

- `continue` — the plugin stays enabled.
- `disable`, or a missed window — the host example disables the plugin in memory. Listeners unregister. The process is not killed by corrupting files.

A Running session that goes 30 seconds without an accepted heartbeat is a missed lease. The next hello for that license suspends the seat, and a heartbeat that arrives after the lease suspends it too. There is no separate sweeper. Inside the process, `seraphim-lease` wipes `K_session` if the heartbeat thread stops updating, and the product ticket expires so woven methods return their default. The loaded classes remain in Metaspace until the loader is dropped. Disabling means the host stops calling the product.

> **Measure — Heartbeat disable**
> - What: the server can turn a running, fully loaded plugin off by rejecting the heartbeat.
> - Why / attack vector: revocation takes effect without waiting for the next process start.
> - Limitation: a rebuilt artifact can omit the call. That rebuild is the dump case, answered by watermark and seat revoke.

## Versioning

`ver` is on `ClientHello`. The server accepts a small window. Cryptographic suites are a server-fixed set. The client does not negotiate down to a weaker suite.

## Conformance

`protocol/conformance.test.ts` covers a valid walk, a bait blob that is not a class, replayed tokens, skipped stages, a full seat, a Windows request without the flag, a native hello that does not mint a token, and a heartbeat that returns `disable`. The Java client has its own tests. There is no generated Rust protocol crate in that suite.

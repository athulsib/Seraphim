# 13 - Roadmap

> Part of the **Seraphim v3** design set. Prev: [`12-design-patterns.md`](12-design-patterns.md) — Back to [`00-overview.md`](00-overview.md).

Build the server and the real channel first. The costume is cheap and late. Do not extend the v2 loader or the partial client tree. New modules follow [`11-tech-stack.md`](11-tech-stack.md) and [`12-design-patterns.md`](12-design-patterns.md).

```mermaid
flowchart LR
    P0["P0 submodule and schema"] --> P1["P1 real channel"]
    P1 --> P2["P2 seats and vault"]
    P2 --> P3["P3 runtime-pre"]
    P3 --> P4["P4 streamed checks"]
    P4 --> P5["P5 runtime-post and native"]
    P5 --> P6["P6 preloader costume"]
    P6 --> P7["P7 watermark and score"]
```

## Phase 0 — Submodule and schema

- Add `control-plane/` as a git submodule of `https://github.com/athulsib/lukittu-srph`.
- In the fork: Prisma models for blobs, sessions, violations, and watermarks. Windows delivery is license metadata `seraphim.windowsAllowed=true`, not a new column.
- Routes for bait, hello, stage, heartbeat, and native.
- Confirm the fork still boots with Lukittu's existing verify and heartbeat tests.

Exit: a team, a license, and `hwidLimit` work as they do today. Seraphim tables migrate.

## Phase 1 — Real channel

- `hello` and `stage` with pinned TLS, X25519, Ed25519, HKDF, AEAD, and the state machine through `SecurityStreaming` using a fixture class.
- Bait route returns a fixed fixture blob. No Java client yet beyond a test harness.
- Conformance vectors in `protocol/`.

Exit: replay, skip, and a bad signature fail. A valid harness walks to the first fixture class. No `ObjectInputStream` anywhere on the new routes.

## Phase 2 — Seats and vault

- Strong fingerprint stored as the Lukittu HWID. Over `hwidLimit` is terminal.
- Metadata `seraphim.windowsAllowed=true` gate. The route must not send the Windows blob when the flag is absent.
- Vault re-wraps one blob per response. Java context and native context use different keys.
- Dashboard page `/dashboard/seraphim`. Blob bytes go in through `POST /api/seraphim` and are stored with `wrapAtRest`, not through the S3 release-file upload.

Exit: a third fingerprint on a two-seat license is denied. Two sessions get different ciphertext. A Windows request without the flag receives no image.

## Phase 3 — Runtime-pre

- Gradle module, isolated loader, secret holder, hand-rolled CBOR, OSHI fingerprint.
- Generic cursor against the Phase 1 server.
- Arch test forbidding system properties as a secret store.

Exit: a Paper example and the generic example both reach the fixture class. The public jar does not contain runtime-pre.

## Phase 4 — Streamed checks

- Check classes from [`06-security-stage.md`](06-security-stage.md).
- Server-chosen order. Cursor has no check names in its constant pool.
- Signals stored as violations with weights.

Exit: failing to request class N means class N+1 is absent from the isolated loader. Signals show up on the license in the dashboard.

## Phase 5 — Runtime-post and native

- `NativeEntry` only. The JNI method names are a stable contract. The class file is not renamed.
- Windows PE prologue that imports `bcrypt.dll` and `kernel32.dll`, plus a JNI stub that does not decrypt and does not speak HTTP. The image is not written to disk. Fail closed otherwise.
- `POST /seraphim/native`, `K_native` unwrapped by the prologue, `defineClass` on a child product loader, wipe after the call.
- The class in the SRPH body runs through the host example. Heartbeat `disable` unregisters it. The first heartbeat after the native hello moves the session to `Running`.

Exit: a Linux run loads a complete sample plugin and disables it when the heartbeat is rejected. A forced map failure creates no file. Java sources contain no HotSpot offsets.

## Phase 6 — Preloader costume

- Flat `me.athishh.seraphim` sources. The bait body is Ed25519-signed and TLS is pinned off loopback. The costume stays readable. There is no obfuscator.
- Examples call it.
- Weak hash echoed by runtime-pre.

Exit: a decompiled public jar shows the local checksum and does not show X25519, the check list, or JNI.

## Phase 7 — Watermark and score

- Per-license artifact rewrite in the vault.
- Honeypot constant in the preloader.
- Score thresholds wired to Lukittu suspend.
- Known-good Java 21 JVM hashes as a signal only.

Exit: two seats receive behavior-identical artifacts that the matcher attributes correctly. A honeypot request flags the license. An unknown JVM hash does not, by itself, deny a seat under the limit.

## Done when

- The server is the only place that grants a seat, a Windows image, or the next blob.
- The public jar's protection code is the costume.
- Runtime-post is absent unless the check chain completed inside our cursor, and a custom client is documented as able to request that state with a live seat.
- The product key is not on the Java channel.
- The loaded plugin is the full product and stops being called when the heartbeat says disable.
- The remediation ceiling is unchanged: disable, revoke, log.
- Streamed jars are plain class files. An obfuscator is not part of this build.

## Out of this roadmap

- White-box crypto.
- A second native unpacker.
- Bytecode-verification tampering.
- A Java obfuscator. Stable JNI names and a server-named check class made a rewriting pass redundant. The product body is a jar of at most 16MB, defined in memory. The bait body is already signed.
- Hard geo blocks.
- Destructive responses.

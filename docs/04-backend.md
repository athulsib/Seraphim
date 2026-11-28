# 04 - Backend (Lukittu fork)

> Part of the **Seraphim v3** design set. Prev: [`03-protocol.md`](03-protocol.md) — Next: [`05-preloader.md`](05-preloader.md).

The control plane is not a new service. It is [athulsib/lukittu-srph](https://github.com/athulsib/lukittu-srph), checked out as a git submodule at `control-plane/`. Seraphim changes are committed in that repository.

Lukittu is already the licensing product: teams, customers, licenses, `hwidLimit`, verify, heartbeat, releases, and a dashboard. Seraphim keeps those and adds a stage machine.

## What stays Lukittu

| Lukittu piece | Seraphim use |
| --- | --- |
| Team | The tenant. Every Seraphim route is under a `teamId`. |
| License, customer, product | Issuance, expiry, suspend, revoke. Dashboard stays the admin UI. |
| `hwidLimit` | Hard seat count for the **strong** fingerprint. |
| `POST .../verification/verify` | Optional compatibility for non-Seraphim products. Seraphim's own handshake performs the same license checks inside the stage machine. |
| `POST .../verification/heartbeat` | License-still-valid half of the running heartbeat. Seraphim's heartbeat calls this policy and adds stage signals. |
| PostgreSQL and Redis | Same databases. New tables live in `@lukittu/shared` Prisma schema. |
| `apps/web`, `apps/bot` | Dashboard and Discord bot. Bot commands keep managing licenses. |

## What Seraphim adds

A route group:

```text
POST /api/v1/client/teams/{teamId}/seraphim/bait
POST /api/v1/client/teams/{teamId}/seraphim/hello
POST /api/v1/client/teams/{teamId}/seraphim/stage
POST /api/v1/client/teams/{teamId}/seraphim/heartbeat
POST /api/v1/client/teams/{teamId}/seraphim/native
```

`bait` speaks the dumb hop from [`03-protocol.md`](03-protocol.md). The preloader calls `endpoint + "/seraphim/bait?productId=" + product`. `hello`, `stage`, and `heartbeat` speak the real channel. `native` is the prologue's hello.

`teamId` is a UUID. The plugin `product` value is the product UUID. The license key is five groups of five characters from `A-Z` and `0-9`. Hello and heartbeat inherit those checks from Lukittu. A native hello that verifies does not increment the counter, does not issue a token, and does not wipe `K_native`. The route saves the live session afterward, because loading it unpacked a new object. A stage or heartbeat reply is sealed with the request's counter. A successful heartbeat also upserts the session row so the stored state updates.

The stock classloader route, `GET /api/v1/client/teams/{teamId}/verification/classloader`, stays for ordinary Lukittu products. Seraphim does not use it. That route returns one file wrapped under a session key the client supplies. Seraphim wraps each payload on the server under a key the client did not choose. Checks still arrive one class at a time. The native image body is a jar of at most 16MB.

### Request pipeline

1. Team and license resolved with Lukittu's existing lookups. License keys are stored hashed.
2. Rate limit per IP and per license, Redis token bucket.
3. Schema validation. Closed enums, bounded sizes, no unknown fields. The bait parser is a separate, strict decoder. Neither parser deserializes objects.
4. On the real channel: AEAD, then token verify.
5. `SessionService` advances the state machine from [`03-protocol.md`](03-protocol.md).

> **Measure — Schema-validated routes, no deserialization**
> - What: bait and real-channel bodies are data, validated before use.
> - Why / attack vector: removes the v2 `ObjectInputStream.readObject` sink on the server.
> - Limitation: none on this class of bug. The bait hop is a separate, signed frame. See [`03-protocol.md`](03-protocol.md).

## Module split inside the fork

Follow Lukittu's existing layout. Do not invent a second web app.

- `packages/shared` — Prisma models for Seraphim sessions, stage counters, blobs, watermarks, and violation rows. Those blobs hang off Lukittu's existing `Release`. License and team models stay the upstream ones. Windows delivery is license metadata `seraphim.windowsAllowed=true`, not a new column.
- `apps/web` — the five client routes above, plus `POST /api/seraphim` for release upload. Domain code does not import Next.js. Route handlers are the adapter.
- Dashboard — one page at `/dashboard/seraphim`, labeled Seraphim in the en, es, fi, pl, and zh navigation files. It shows Events, then Infractions, then counts, releases, and seats. Events are client start, stage, protected jar running, and session stopped. Infractions are scored signals. Stage names are not infractions. Suspend and restore are on the seats table. The API also returns sessions and watermarks. The page does not render those two lists. Windows delivery stays license metadata `seraphim.windowsAllowed=true`. There is no Windows checkbox and no second web app.

```mermaid
flowchart TD
    subgraph web [apps/web]
        Routes["seraphim route handlers"]
        Session["SessionService"]
        Verify["Verifiers"]
        Vault["VaultService"]
        Score["ViolationEngine"]
    end
    subgraph shared [packages/shared]
        Prisma["Prisma"]
    end
    Routes --> Session
    Session --> Verify
    Session --> Vault
    Session --> Score
    Session --> Prisma
    Verify --> Prisma
```

## Data the fork must store

Lukittu already stores teams, products, licenses, customers, and HWID rows. Seraphim adds:

| Record | Holds |
| --- | --- |
| `Release` (Lukittu) | The product release these blobs belong to. Seraphim does not create a parallel release table. |
| `SeraphimBlob` | ciphertext at rest, kind, name, sha256, foreign key to `Release`. Kinds: `RUNTIME_PRE`, `CHECK`, `RUNTIME_POST`, `NATIVE_LINUX`, `NATIVE_WINDOWS`, `ARTIFACT`. |
| `SeraphimSession` | license id, state, counter, strong fingerprint, weak hash, risk score. Live keys and the counter live in Redis. The row is the audit copy. |
| `SeraphimViolation` | session id, type, weight, evidence. |
| `SeraphimWatermark` | mark to license, so a leaked artifact can be traced. |
| License metadata `seraphim.windowsAllowed=true` | Manual vetting bit, stored in Lukittu's existing metadata rows. Absent means Linux only. |

Seat rows are Lukittu's hardware identifiers. The value stored against `hwidLimit` is the strong fingerprint from runtime-pre. The weak preloader hash is a column on the session, not a seat.

A new strong fingerprint is inserted if the license has fewer than `hwidLimit` seats. Otherwise the handshake returns `Terminal`. Staff free a seat from the existing HWID screen. There is no soft tolerance and no automatic rebind.

## Verifiers

Each verifier returns a signal with a weight, or a hard gate.

| Verifier | Result |
| --- | --- |
| License status and expiry | Hard gate |
| Strong fingerprint against `hwidLimit` | Hard gate when the distinct count would exceed the limit |
| Windows request without metadata `seraphim.windowsAllowed=true` | Hard gate. No Windows image is sent. |
| Stage token | Hard gate |
| IP blacklist or hardware blacklist | Hard deny. |
| Preloader digest of `Load.class` | The first successful hello stores it. A later different digest is weight 100, reason `preloader checksum mismatch`, and no product jar is sent. Do not set this by hand. |
| Costume weak hash | Signal. It is not the `Load.class` digest and it is not a seat. |
| JVM identity versus the known-good set | Signal. Unknown is not a hard fail. While `KNOWN_JVM_HASHES` is empty, a hash records nothing. |
| Country on a Seraphim route | Weight 0. Not a hard block. |
| Check-class evidence | Signal. Never a local verdict echoed back as truth. |

> **Measure — Server-side gates**
> - What: license, seat count, Windows flag, and token order are decided in the fork.
> - Why / attack vector: patching a client check does not mint a seat or a Windows image.
> - Limitation: evidence fields can be forged by a custom client. Forged "all clear" signals do not skip the token machine, and they can still look wrong next to the seat's history.

## Scoring

Weighted scores accumulate on the license as violation rows. The shipped rule suspends the Lukittu license when that sum is at least 100. While `KNOWN_JVM_HASHES` is empty, a JVM hash records nothing. When the list has entries, an unknown hash weighs 20 once per license per hash and does not, by itself, suspend or deny a seat. A honeypot hit weighs 100. A country blacklist on the Seraphim routes is a weight-0 note and is not added to the sum. No action in this engine touches a customer's files. The signal list is in [`10-deception-and-telemetry.md`](10-deception-and-telemetry.md).

## Vault

`VaultService` is the only code that unwraps release blobs.

- Blobs are encrypted at rest.
- On delivery, the vault re-wraps that one blob for the current session.
- Check classes and runtime-post are wrapped for `K_session`.
- The native image and the artifact are wrapped for `K_native`.
- The artifact wrap is watermarked for the license before encryption. See [`10-deception-and-telemetry.md`](10-deception-and-telemetry.md).
- Plaintext caches stay inside the vault process. Logs never contain key bytes.

Re-wrapping means two sessions do not share ciphertext. A captured payload does not decrypt under another session's key.

## Admin

Operators use the Lukittu dashboard, with the Seraphim pages above. Admin authentication stays Lukittu's. Client routes never accept dashboard cookies as authority.

Staff operations: issue and revoke licenses, set `hwidLimit`, set license metadata `seraphim.windowsAllowed=true`, clear a seat, read the Seraphim page. Blob upload for a live release is `POST /api/seraphim`. `RUNTIME_PRE`, `NATIVE_LINUX`, `NATIVE_WINDOWS`, and `ARTIFACT` may be up to 16MB plus 256KB. `CHECK` and `RUNTIME_POST` stay at 1MB. The product body is a jar of at most 16MB. `RUNTIME_POST` must be exactly `com/seraphim/runtime/post/NativeEntry.class` and `stub/windows-x86_64.dll`. The handler stores ciphertext in a BYTEA column through `wrapAtRest`. It is not the S3 release-file upload.

## Operational notes

- Secrets for `K_id`, `K_token`, and release wrap keys live in the fork's secret store, not in git.
- The protocol handlers cannot export raw long-term keys. They can ask the vault to wrap one blob.
- Audit log every state transition and every staff change.
- Lukittu is AGPL-3.0. Running a modified fork as a network service means offering that fork's source to users of the service. The Java client and the native image are a separate program that speaks the API. Keep the boundary real: the loader does not link Lukittu source.

## Build and registration

CI in the Seraphim repo builds client modules and writes hashes. A release upload stores each blob and its hash as a `SeraphimBlob` on the existing Lukittu `Release`, encrypted at rest. The client does not supply the expected blob hash. The preloader digest is separate: the first successful hello stores the SHA-256 of `Load.class`.

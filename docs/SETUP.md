# Setup

Build the client, run the control plane, and upload a release. The session itself is [the README](../README.md). Routes, caps, and scores are [04-backend.md](04-backend.md) and [10-deception-and-telemetry.md](10-deception-and-telemetry.md).

## Requirements

| Piece | What to install |
| --- | --- |
| Java modules | A JDK that can compile `--release 21`. The Paper proof runs on Java 25 (Corretto). |
| Control plane | Node.js 22 or newer, pnpm 11 or newer |
| Data | PostgreSQL, and Redis. Leave `REDIS_PASSWORD` unset when Redis has no password. |
| Prologue | Windows. Visual Studio 2022 with the x64 toolchain, so `cl` and `link` can see `bcrypt.lib` and `kernel32.lib`. |
| Stub | Rust, with the `x86_64-pc-windows-msvc` target. The crate is `native-stub/`. |
| Paper proof | A Paper server jar whose name starts with `paper-` and ends with `.jar`, placed in `build/paper-smoke/` before the pipeline runs. |

Do not commit `.env` files, identity pins, or private keys. Pin resources are written for a build and deleted afterwards. They are not part of the source tree.

## Build the client

From the repository root, on Windows:

```bat
gradlew.bat test
gradlew.bat :examples:paper-plugin:build
gradlew.bat :runtimes:pre-security:stageJar
```

`examples/paper-plugin/build/libs/paper-plugin.jar` is the public plugin. It contains the example and the preloader. Runtime-pre, the checks, runtime-post, and the native image are not inside it. Those are release blobs.

The prologue is C. The Paper pipeline compiles `native-prologue/crypto.c`, `tweetnacl.c`, and `prologue.c`, and links a DLL that exports `seraphim_prologue` and `seraphim_attest` against `bcrypt.lib` and `kernel32.lib`. The stub rejects any other import. Build the stub with:

```bat
cargo +stable-x86_64-pc-windows-msvc build --release --manifest-path native-stub/Cargo.toml
```

Class files are Java 21 bytecode. `NativeEntry.enter`, `attest`, `renew`, `permit`, and `load` stay those names. The server and the stub look them up.

## Control plane

```bat
cd control-plane
pnpm install
```

Copy `apps/web/.env.example` to `apps/web/.env`, and `apps/bot/.env.example` to `apps/bot/.env`. Fill every value the fork's schema requires. Two of them are exact lengths:

- `ENCRYPTION_KEY` is exactly 32 characters. It is the Lukittu key.
- `HMAC_KEY` is exactly 32 characters.
- `JWT_SECRET` is at least 32 characters.
- `SERAPHIM_WRAP_KEY` is at least 32 characters. Seraphim hashes it and seals release blobs with the result. The server does not start a Seraphim route with a missing or shorter value, and there is no built-in default.
- `SERAPHIM_ED25519_PKCS8` and `SERAPHIM_ED25519_SPKI` are the base64 DER of the server identity pair. Copy the 32 raw public bytes into `/seraphim-identity.pin`.
- `SERAPHIM_TOKEN_PKCS8` and `SERAPHIM_TOKEN_SPKI` are a second Ed25519 pair, used only to sign stage tokens.

Generate the two pairs with Node, from any directory:

```bat
node -e "const c=require('crypto'); for (const n of ['SERAPHIM_ED25519','SERAPHIM_TOKEN']) { const k=c.generateKeyPairSync('ed25519'); console.log(n+'_PKCS8='+k.privateKey.export({type:'pkcs8',format:'der'}).toString('base64')); console.log(n+'_SPKI='+k.publicKey.export({type:'spki',format:'der'}).toString('base64')); }"
```

Point `DATABASE_URL`, `DATABASE_USERNAME`, `DATABASE_PASSWORD`, and `DATABASE_NAME` at PostgreSQL. Set `REDIS_HOST` and `REDIS_PORT` (the example uses port `6382`). Do not set `REDIS_PASSWORD` unless that Redis instance requires one. An empty password is still sent as a password.

Then:

```bat
pnpm db:generate
pnpm db:migrate
pnpm dev
```

`pnpm dev` starts the Lukittu web app and the bot. The web app serves both the existing Lukittu routes and the Seraphim routes. There is no second server.

The client endpoint configured in a plugin is the team URL:

```text
https://your-host/api/v1/client/teams/<teamId>
```

The preloader appends `/seraphim/bait?productId=<productId>`. Runtime-pre uses `/seraphim/hello`, `/seraphim/stage`, and `/seraphim/heartbeat` on that same prefix. The prologue uses `/seraphim/native`. All five are `POST`. Literal host `127.0.0.1` may be cleartext HTTP. Every other host must be HTTPS and must match the TLS pin baked into that build. When the team URL is already `http://127.0.0.1`, runtime-pre passes it to the prologue and does not apply the TLS pin. For any other host, runtime-pre listens on `127.0.0.1` and forwards that one native POST to the team URL.

### Identity pins

Each build has a 32-byte Ed25519 identity public key. Those bytes are the raw public key, not an SPKI wrapper. The preloader and runtime-pre read them from the classpath resource `/seraphim-identity.pin`. A non-loopback build also needs `/seraphim-tls.pin`, the 32-byte SPKI of the server certificate. A missing or wrong-length pin fails closed. Generate the pair on the server that holds the private key, copy only the 32 public bytes into those resources for the build, and do not commit them.

Literal `http://127.0.0.1` is cleartext. `NativeRelay` passes that host straight to the prologue and does not apply the TLS pin. For any other host, runtime-pre listens on `127.0.0.1` and forwards the native POST on the pinned channel.

## Operate a release

Sign in to the Lukittu dashboard and open **Seraphim** (`/dashboard/seraphim`). Creating the team, the product, the customer, and the license is the normal Lukittu flow. Set `hwidLimit` on the license. A new strong hardware fingerprint past that limit is a hard deny. Staff delete the old seat when a customer changes hardware. There is no automatic grace. The page shows Events, then Infractions, then seat and release counts, then releases and seats. Suspend and restore are on the seats table.

Windows images are sent only when the license metadata `seraphim.windowsAllowed` is `true`. Without that flag a Windows request ends the session and no image is sent.

The first successful hello stores the SHA-256 of the preloader class `me/athishh/seraphim/Load.class`. Do not set that digest by hand. A later hello that presents a different digest revokes the license as `preloader checksum mismatch` (weight 100) before any product jar is delivered. The full score table is in [10-deception-and-telemetry.md](10-deception-and-telemetry.md).

Upload a release with `POST /api/seraphim` while a dashboard session is selected on the team. The JSON body is:

| Field | Meaning |
| --- | --- |
| `productId` | The Lukittu product id |
| `version` | Release version string |
| `blobs` | One or more blobs |

Each blob is `{ "kind", "name", "orderHint", "data" }`. `data` is base64 of the plaintext blob. `kind` is one of `RUNTIME_PRE`, `CHECK`, `RUNTIME_POST`, `NATIVE_LINUX`, `NATIVE_WINDOWS`, `ARTIFACT`. `RUNTIME_PRE`, `NATIVE_LINUX`, `NATIVE_WINDOWS`, and `ARTIFACT` may be up to `IMAGE_MAX`: 16MB plus 256KB. `CHECK` and `RUNTIME_POST` stay at `SMALL_BLOB_MAX`, 1MB. The product body inside the native image is a jar of at most 16MB. The handler hashes the plaintext, wraps it at rest, and stores it on a Lukittu `Release`. This is not the S3 release-file upload. The client never supplies the expected hash.

`NATIVE_WINDOWS` is one SRPH frame. Its body is a jar of at most 16MB, or one class under that cap, watermarked per class before it is sealed. That body is the product the loader defines in memory. Check classes are the individual `.class` files the cursor defines, in server order. `RUNTIME_POST` is a jar of exactly two entries: `com/seraphim/runtime/post/NativeEntry.class` and `stub/windows-x86_64.dll`. Any other entry is rejected. The shipped prologue is Windows. A live session moves from the native hello to `Running` on the next accepted heartbeat, so an `ARTIFACT` blob is stored if you upload one and is not what the loader delivers today.

The sample plugin reads `plugins/SeraphimSample/config.yml`:

```yaml
license: "XXXXX-XXXXX-XXXXX-XXXXX-XXXXX"
endpoint: "https://your-host/api/v1/client/teams/<teamId>"
product: "<product-uuid>"
```

`license` is the Lukittu key: five groups of five characters from `A-Z` and `0-9`. `product` is the product UUID. The sample plugin logs `seraphim sample enabling` on start and `seraphim sample stopping` when a heartbeat disables it. It does not log the license key. That sample is the host `JavaPlugin`. The protected product is not.

Discord lifecycle titles and colors are in [10-deception-and-telemetry.md](10-deception-and-telemetry.md).

## Check a build

Protocol conformance, from the repository root:

```bat
node --import ./protocol/register.mjs --experimental-strip-types --test protocol/conformance.test.ts
```

The Paper proof, on Windows, with a `paper-*.jar` already in `build/paper-smoke/`:

```bat
node --import ./protocol/register.mjs tooling/paper-smoke/pipeline.mjs
```

That pipeline builds the prologue and the stub, writes the identity pin for the run, starts Paper on game port `25574`, and checks an honest load, a bad bait signature, and a JDWP deny. It deletes the pin files when it finishes. A successful run prints `pipeline passed`.

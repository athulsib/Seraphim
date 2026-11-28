# 12 - Design Patterns and Module Boundaries

> Part of the **Seraphim v3** design set. Prev: [`11-tech-stack.md`](11-tech-stack.md) — Next: [`13-roadmap.md`](13-roadmap.md).

The preloader is exempt from this chapter's packaging rules. It is supposed to look unstructured. Every other module follows the boundaries below.

## Rules

1. The server produces verdicts. Client code produces evidence.
2. The cursor does not know which check it is running.
3. Host APIs stay in `examples/`. Core modules do not import Paper.
4. A secret has one holder type and no static accessor.
5. OS and host differences sit behind a small interface with one implementation per target.

## Patterns

| Pattern | Where | Role |
| --- | --- | --- |
| State machine | `SessionService` in the Lukittu fork | Legal stage transitions |
| Strategy | Check classes, verifiers | One file, one signal or one gate |
| Generic cursor | runtime-pre | Define the class the server named |
| Adapter | `examples/paper-plugin`, `examples/generic-app` | Host lifecycle |
| Repository | Prisma models in `@lukittu/shared` | Sessions, blobs, seats |
| Separate loaders | runtime-pre and the native bridge | Isolated loader versus product loader |

## Preloader

Package `me.athishh.seraphim`. A few package-visible classes. No `com.seraphim` prefix. No ports-and-adapters diagram inside this jar. The host example calls one public method.

## Runtime-pre

```text
com.seraphim.runtime.pre.bootstrap
com.seraphim.runtime.pre.transport
com.seraphim.runtime.pre.crypto.aead
com.seraphim.runtime.pre.crypto.kex
com.seraphim.runtime.pre.stage
com.seraphim.runtime.pre.identity
com.seraphim.runtime.pre.loader
com.seraphim.runtime.pre.secret
```

`stage` depends on `transport`, `crypto`, `loader`, and `secret`. It does not depend on a check implementation. Checks are loaded by name.

`secret.SecretHolder` has `put`, `use`, and `wipe`. It has no method that writes a system property.

## Runtime-post

```text
com.seraphim.runtime.post.NativeEntry
```

One type. Native method plus the buffer argument. No package for "maps", "flags", or "decrypt".

## Security checks

```text
com.seraphim.security.checks.api.Check
com.seraphim.security.checks.api.Signal
com.seraphim.security.checks.runtime
com.seraphim.security.checks.identity
com.seraphim.security.checks.integrity
com.seraphim.security.report
```

```java
public interface Check {
    Signal run();
    default Signal sample() { return run(); }
}
```

`run` returns evidence. It does not throw to mean "banned", and it does not call `System.exit`.

## Native image

`native-prologue` is the PE that speaks HTTP, unwraps `K_native`, decrypts the body, and calls `defineClass`. `native-stub` is the JNI entry. It maps the prologue and does not decrypt, does not speak HTTP, and does not take a path to the image. The stub DLL is written only so `System.load` has a path.

## Control plane

Inside the Lukittu fork, route handlers are adapters. `SessionService`, verifiers, the vault, and the scorer do not import Next.js. Prisma is behind repository functions in `packages/shared` so the session unit tests can use a fake.

```text
Verifier { id: string; check(ctx, evidence): Signal | HardGate }
```

A hard gate stops delivery. A signal updates the score. The type makes that split obvious in review.

## Shared contract

`protocol/` holds the conformance test and the vectors. The codecs are hand-rolled in the control plane and in runtime-pre. The bait hop has a fixture in that same suite: exact bytes in, exact accept or reject. Unknown CBOR fields fail the real channel.

## Tests

- Session machine: happy path, skip, replay, seat exhaustion, Windows without the flag, heartbeat `disable`.
- Cursor: given a fake server that names classes, it defines only those classes and does not contain their names in its own constant pool.
- Secret holder: a test that fails the build if production code calls `System.setProperty` with a key-shaped value. A simple arch-unit or forbidden-API check is enough.
- Native: the prologue wipes after `defineClass`. A rejected image does not create a file. The stub DLL is the only file the Java side writes, and only after the checks.
- No tests for destructive behavior. There is none.

## Dependency direction

```text
examples -> preloader
preloader -> (no seraphim modules)
runtime-pre -> protocol types
security checks -> signal types only
runtime-post -> nothing in security or runtime-pre
native-stub -> JNI only. It does not import the Java protocol types
control-plane routes -> SessionService -> repositories
```

Runtime-pre loads the other Java stages by bytes. It does not compile against their implementations. That dependency direction is what keeps the check list out of the first streamed jar.

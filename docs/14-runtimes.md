# 14 - Runtimes

> Part of the **Seraphim v3** design set. Prev: [`05-preloader.md`](05-preloader.md) — Next: [`06-security-stage.md`](06-security-stage.md).

Two streamed Java modules sit between the preloader and the native loader. They are not in the shipped jar. They exist so the on-disk preloader can stay dumb, and so the JNI entry is not delivered until the check chain has succeeded.

## Placement rules

Java is dumpable. These modules are allowed to hold:

- `K_session`, for decrypting **check classes**, the runtime-post class, and heartbeats. Java zeros `K_native` at the split. `K_session` cannot open the product.
- A generic cursor that defines a class whose name the server supplied.
- Signal objects.
- The stage token currently in use.

They are forbidden to hold:

- HotSpot struct layouts, flag tables, or `libjvm` offsets.
- Code that maps an executable image.
- The product key, or plaintext product classes.
- A list of upcoming check names.

The product key is created and used inside the native loader. See [`09-key-management.md`](09-key-management.md).

## Runtime-pre

Module path: `runtimes/pre-security/`.

Packages:

```text
com.seraphim.runtime.pre.bootstrap     entry the preloader calls
com.seraphim.runtime.pre.transport     pinned TLS, framing
com.seraphim.runtime.pre.crypto        X25519, Ed25519 verify, HKDF, AEAD
com.seraphim.runtime.pre.stage         generic cursor and token holder
com.seraphim.runtime.pre.identity      strong HWID collection
com.seraphim.runtime.pre.loader        isolated ClassLoader
```

### What it does

1. Opens the real channel and performs the handshake in [`03-protocol.md`](03-protocol.md).
2. Sends the strong hardware fingerprint. The server binds or rejects the seat here.
3. Sends the weak hash the preloader computed, as a side signal.
4. Asks for the next class. The server returns a name, ciphertext, and the next token.
5. Decrypts that one class with the session key, defines it in the isolated loader, runs it, and returns the signal.
6. Repeats until the server's state moves to runtime-post delivery.
7. Defines `NativeEntry` from the runtime-post jar when it arrives, loads `stub/windows-x86_64.dll` from that same jar, then hands `NativeEntry` the stage token and the endpoint. The jar must contain exactly those two entries. Runtime-pre does not contain the JNI method itself.

The cursor is generic. It does not switch on check type. A hardcoded catalog in this module would publish the defense list in the first streamed blob.

```mermaid
sequenceDiagram
    participant P as Preloader
    participant R as runtime-pre
    participant S as Server
    P->>R: define and enter
    R->>S: ClientHello, strong HWID, weak hash
    S-->>R: ServerHello, token, first check class
    loop until server advances
        R->>R: decrypt, define, run
        R->>S: token and signal
        S-->>R: next class or runtime-post
    end
```

> **Measure — Generic server-driven cursor**
> - What: runtime-pre defines whatever single class the server names next.
> - Why / attack vector: the check list is not recoverable from the preloader or from runtime-pre alone. A run that fails early never receives the remaining classes.
> - Limitation: each class that was defined stays loaded. A custom client can request the same sequence if it holds a valid seat and speaks the protocol.

### Secrets in this module

Session keys and the current token live in a non-static holder passed by reference. They are never written to system properties, environment variables, or static fields. At the split, runtime-pre zeros `K_native` and keeps `K_session`. Heartbeats decrypt with `K_session`. It is wiped when the answer is `disable`, `Terminal`, or `Revoked`, when the token is null, or when the walk throws. The prologue derives its own wrap key and unwraps the server's `K_native`.

> **Measure — Scoped secret holder**
> - What: session material is an instance field with an explicit wipe, unreachable from other plugins.
> - Why / attack vector: closes the v2 hole where the session key was a system property any code in the JVM could read.
> - Limitation: a heap dump during the check phase still finds the object. That key decrypts check classes, not the product.

### Identity collection

OSHI and JNA are dependencies of this module only. The preloader does not ship them. The strong fingerprint's composition is specified in [`08-hwid-and-attestation.md`](08-hwid-and-attestation.md).

## Runtime-post

Module path: `runtimes/post-security/`.

One class in source: `com.seraphim.runtime.post.NativeEntry`.

The server sends it only after the check chain is complete and the session state is `RuntimePost`. The delivered blob is a jar of exactly two entries, `com/seraphim/runtime/post/NativeEntry.class` and `stub/windows-x86_64.dll`. Nothing in the build renames the class. The JNI method names are the contract. See [`11-tech-stack.md`](11-tech-stack.md).

### What it does

1. Receives the current stage token, the server endpoint, and the SRPH bytes from the cursor. It does not open them, and it does not speak `/seraphim/native`. The prologue does.
2. Calls a single native entry with that buffer. Before that, runtime-pre has loaded the stub from a `seraphim-stub` directory. That DLL is the only file written, and only after the checks.
3. Returns. It does not map the image, parse the PE, patch flags, or decrypt the product.

The native library's own code performs the in-memory map. The Java side is the call. Keeping the map out of Java is the point of the split: a heap dump of the check phase has neither the stub nor the image, and a dump of `NativeEntry` still lacks the offsets.

```mermaid
flowchart LR
    Cursor["runtime-pre cursor"] -->|token, endpoint, ciphertext bytes| Entry["NativeEntry"]
    Entry -->|JNI call| Native["native image maps itself"]
```

> **Measure — Withheld JNI stub**
> - What: the only Java class that names the native entry is delivered after the check chain.
> - Why / attack vector: an attacker still running our loader who dies on an early check never receives the bridge or the native bytes in that attempt.
> - Limitation: a finished run defines the class. A custom client with a seat can request the `RuntimePost` state directly. The stub contains no VM offsets and no product key.

### What runtime-post must not grow into

It is not a second security framework, not a class pool, and not a place to hide flag tables "just for a moment." If a helper is needed to pass the buffer, it stays in this one class. New behavior belongs in the native loader.

## Isolated loader

Runtime-pre creates the isolated loader and defines every subsequent security class and `NativeEntry` there. The product loader is a separate `ClassLoader`. After the prologue decrypts a jar, `ProductLoader.install` defines and links those classes and runtime-pre calls `Seraphim-Entry.enable`. That loader is not Paper's `PluginClassLoader`, so the product is not constructed as a `JavaPlugin` and `onEnable` does not run. Host examples never receive the isolated loader reference. Details are in [`01-architecture.md`](01-architecture.md).

## Heartbeats after handoff

The first heartbeat runs on the handoff thread, before any sleep. If the answer is `continue`, runtime-pre starts a daemon thread named `seraphim-heartbeat`. That thread sleeps 3000ms, then heartbeats, and repeats. `K_session` stays live for those calls. On `disable`, a null token, `Terminal`, `Revoked`, or an exception, the holder is wiped and the host example disables the plugin in memory. The Paper sample logs `seraphim sample stopping` and unregisters its listeners. The product class is not deleted from disk because it was never written there. See [`03-protocol.md`](03-protocol.md).

## Build notes

- Java 21 bytecode, JDK crypto, no Bouncy Castle. The Paper proof runs on Java 25.
- A small hand-rolled CBOR codec in `runtime.pre.transport`, so the streamed jar is not fingerprinted as a known library.
- `NativeEntry`'s native method names remain the contract. The class file is not rewritten by an obfuscator.
- Neither module is inside the public plugin jar.

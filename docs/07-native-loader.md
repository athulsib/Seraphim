# 07 - Native Loader

> Part of the **Seraphim v3** design set. Prev: [`06-security-stage.md`](06-security-stage.md) — Next: [`08-hwid-and-attestation.md`](08-hwid-and-attestation.md).

The native image is one SRPH frame, delivered after runtime-post exists. The prologue inside it is the only component that holds the product key. A small JNI stub maps that prologue and calls it. The stub does not decrypt and does not speak HTTP.

There is no outer loader whose job is to unpack this one. The image body is encrypted in transit. The prologue decrypts it in memory and wipes the buffer. The image is never written to disk. The stub DLL is the only file written, and only after the check chain, because Windows `System.load` needs a path. If the host cannot map the prologue, the session stops. It does not fall back to writing the image to a temp file.

## Boundary

In-memory execution exists so Seraphim's loader and the customer's classes are not sitting in a plaintext file.

- Only this process.
- Only our image and the licensed artifact.
- No persistence: no installed files, no autostart, no registry, no boot changes.
- No writes into other processes.
- On failure: stop, report, leave the machine alone.

> **Measure — One in-memory image**
> - What: one SRPH image, mapped in this process. The product body is not stored next to the plugin as plaintext.
> - Why / attack vector: there is no on-disk copy of the image to open in a disassembler at leisure, and there is no second loader to reverse first. The stub DLL is a path `System.load` requires. It does not contain the product.
> - Limitation: the process owner can dump the mapping. That is the accepted end state in [`02-threat-model.md`](02-threat-model.md).

## How it is entered

`NativeEntry` ([`14-runtimes.md`](14-runtimes.md)) is the Java call. Runtime-pre does not open the image. It passes the stage token, the endpoint, and the SRPH bytes to `enter`.

The frame the server sends has a clear header and a clear prologue. Flag bit 0 of byte 5 is set, and the flags byte is exactly 1. That prologue is a Windows PE that imports `bcrypt.dll` and `kernel32.dll`. The server sends the Windows blob only when license metadata `seraphim.windowsAllowed` is `true`. The client does not choose. A Windows request without that flag is terminal and no image is sent. The image is not written to a temp directory, `Unsafe` is not used, and bytecode verification is not turned off.

```mermaid
flowchart TD
    Req["Stage returns the SRPH frame"] --> Gate{"os windows and seraphim.windowsAllowed"}
    Gate -->|no| Stop["Terminal, no image sent"]
    Gate -->|yes| Enter["stub maps the PE prologue"]
    Enter --> Hello["POST /seraphim/native"]
```

> **Measure — Server-side Windows gate**
> - What: the Windows image is built and stored, and sent only for licenses a human has marked.
> - Why / attack vector: the higher-risk Windows tooling environment does not receive the image for an ordinary seat.
> - Limitation: a whitelisted seat can still leak the image. A non-whitelisted seat can run the Linux build in a VM. The gate is a speed bump plus an audit bit.

## What it does once mapped

1. Does its own X25519 and `POST`s `/seraphim/native` on literal `http://127.0.0.1`. Runtime-pre opens that socket and forwards the body when the team URL is a public host. A team URL that is already `http://127.0.0.1:<port>/...` is handed to the prologue as-is. The Java channel's TLS pin does not apply inside this PE, because the prologue has no TLS stack. The forward uses that pin. See [`03-protocol.md`](03-protocol.md) and [`09-key-management.md`](09-key-management.md).
2. Requires HTTP/1.0 or HTTP/1.1 200 and a `Content-Length` of 192. The header match ignores letter case. Any other status or length fails. Failure from the route is 192 zero bytes.
3. Checks the Ed25519 transcript against the pinned `K_id`, derives the wrap key with HKDF-SHA256 info `seraphim-native-v3` and salt `ephC || ephS || nonceS`, and unwraps `K_native`.
4. Decrypts the SRPH body with that key and no associated data. The body was watermarked for this license before the seal.
5. Decrypts the body into a heap buffer. A jar (`PK`) is handed to `ProductLoader.install` in one call. That call defines and links each class in memory and reads `Seraphim-Entry`. After `enter` returns, runtime-pre calls `enable` on that class. A legacy single class still uses `defineClass`. The buffer is wiped and freed. Nothing is written to disk. The jar, each entry, and the entry count are capped. The inflated jar is at most 16MB.

`ProductLoader` extends `ClassLoader`. It does not extend Paper's `PluginClassLoader`. A product class that extends `JavaPlugin` cannot be constructed, because that constructor requires the plugin class loader. `onEnable` does not run. Listeners that would have been registered there are not registered. The success signal is the log from `enable`, not `onEnable`.

```mermaid
sequenceDiagram
    participant N as Prologue
    participant S as Server
    participant CL as Product loader
    N->>S: native hello, NativeDelivery token
    S-->>N: 192 bytes, K_native wrapped
    N->>N: unwrap, decrypt body
    N->>CL: install jar, or define one class
    N->>N: wipe
```

The Java heap sees plaintext class bytes only for the duration of that call. Metaspace keeps the defined class. That retention is stated here so nobody documents the wipe as if the class were gone.

> **Measure — Product key stays on the native channel**
> - What: artifact ciphertext and its key exist in native memory. Java messages do not contain the key.
> - Why / attack vector: a heap dump taken during the check phase, or a dump of runtime-pre's secret holder, does not decrypt the product.
> - Limitation: a dump of the native mapping, or of the buffer during `defineClass`, still can. The watermark is how that dump is tied to a seat.

> **Measure — Mutual verification as evidence**
> - What: the stage machine still has a `MutualVerify` step for a client that keeps calling `/stage`. The shipped prologue sends its own file digest on the native hello, not on that step, and it does not send digests of earlier stages.
> - Why / attack vector: a mismatch against the release row would mark a seat that patched one stage and not another.
> - Limitation: the live cursor never reaches that step. After the native hello, the next accepted heartbeat moves the session to `Running`. A fully replaced client can report whatever it wants on a later revision. A matching digest would not prove the code was ours.

## Anti-tamper, native only

The prologue hashes the prologue bytes it was given and sends that digest plus a debug sample on the native hello. The sample reads `BeingDebugged`, `NtGlobalFlag`, and hardware-breakpoint enables on the current thread. It walks this process's modules for frida, x64dbg, x32dbg, Scylla, OllyDbg, vehdebug, jdwp, `instrument.dll`, and a few injectors that map a library into the target (`sharpod`, `titanhide`, `hyperhide`, `apimonitor`). `dbghelp` counts only when it is not the copy in `\Windows\System32` or `\Windows\SysWOW64`, because a normal JVM loads the system copy. A debug-port query and a parent-process check are not in this sample: both crashed the manually mapped prologue inside a live JVM. The server wraps `K_native` only when the digest matches the prologue in the release and the sample is clean. The Ed25519 transcript is `native-v3`, the token, the two ephemeral keys, the nonce, and, when the hello carries a measurement, that digest and sample. A hello without a measurement keeps the shorter transcript. A mismatch or a high-confidence sample consumes the hello and records a violation. The prologue hashes those bytes again and samples again immediately before it decrypts the class. A dirty second look wipes the key.

The same measurement is exported as `seraphim_attest`. After the class is defined, each heartbeat asks the stub for a fresh hash and sample and seals both inside the heartbeat AEAD body. The Java side marks that sample dirty when its own report says a JDWP socket is open, an agent frame is visible, bytecode verification is off, or, on Linux, `TracerPid` is not zero. The server disables the plugin and suspends the seat when the hash or the sample does not match. A tool that attaches after `defineClass` fails the next heartbeat. The mapped pages are not what is hashed. A function that returns the saved digest and a clean sample is still a custom client.

The product classes are watermarked per class. A full mark adds a ticket call at the start of each ordinary method. The call asks `NativeEntry.permit()`. The heartbeat refreshes that ticket for 30 seconds. A stale ticket returns the method's default value and does not run the original instructions. A fresh ticket falls through to those instructions. Constructors and the class initializer are left alone. That weave changes method bytecode. The rewritten bytes are not guaranteed to parse with ASM 9.9.1 `ClassReader`. Stripping the call changes the marked class, and the seat that received it is already known.

That digest does not prove the measured pages are the pages executing. A function that returns the original digest, and a sample that returns clean, is a custom client. It receives one watermarked build. An external hypervisor that hides those flags and does not patch the image is outside this design. Customers accept that case in the terms of service.

Java asks HotSpot to set `DisableAttachMechanism` when the option is still false. It refuses to continue when bytecode verification is off. It does not clear `BytecodeVerificationLocal` or `BytecodeVerificationRemote`, and it does not use `Unsafe`.

The stub file is hashed against the decrypted bytes immediately before `System.load`. The file name is not the check. Linux and Windows both delete the file after a successful load when the operating system allows it. The image itself is never written.

> **Measure — Native, version-gated VM hardening**
> - What: best-effort in-process flag updates for the attach listener, on tested Java 21 HotSpot builds, if they are added later. The shipped prologue does not write HotSpot flags.
> - Why / attack vector: raises the cost of attaching a tool after startup to a stock HotSpot.
> - Limitation: a startup agent is already inside. An external dump does not need the attach listener. Untested builds skip the write. Java bytecode does not contain the offsets.

## Packaging

The prologue is C. It links `bcrypt.dll` and `kernel32.dll`. The stub maps a prologue that imports only those two. It does not accept a path to the image.

Commercial virtualizers are not part of this design. A later wrap must not change `NativeEntry`'s calling convention. The design does not depend on that wrap.

## Layout

```text
native-prologue/    Windows PE, bcrypt.dll and kernel32.dll, its own X25519
native-stub/        JNI enter, in-memory map, no decrypt and no HTTP
```

The JNI surface is the entry `NativeEntry` calls. The image itself is not a filesystem path.

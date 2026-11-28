# 06 - Security Stage

> Part of the **Seraphim v3** design set. Prev: `[14-runtimes.md](14-runtimes.md)` — Next: `[07-native-loader.md](07-native-loader.md)`.

The security stage is a set of check classes. The server sends one per token. Runtime-pre defines and runs it. The class returns a signal. It does not enable the plugin, disable the plugin, or decide the next step.

Module path: `security/`.

```text
com.seraphim.security.checks.api          Check, Signal
com.seraphim.security.checks.runtime      agent, debug, dump-tool, gc-flag probes
com.seraphim.security.checks.identity     JVM identity report
com.seraphim.security.checks.integrity    digest of the preloader image
com.seraphim.security.report              signal DTO
```

There is no orchestrator in this module. The cursor is runtime-pre. There is no encrypted class pool here. Check classes are decrypted by runtime-pre with `K_session` immediately before `defineClass`.

## Delivery

```mermaid
sequenceDiagram
    participant R as runtime-pre
    participant C as one check class
    participant S as Server
    S-->>R: class name, ciphertext, token
    R->>C: define and call
    C-->>R: Signal
    R->>S: token and signal
    S-->>R: next class, or runtime-post
```



Order is chosen per session on the server, within dependency limits. Two seats do not need the same order. The client does not know the order in advance.

A class that has been defined stays in the isolated loader. "One at a time" describes delivery, not residence. After a finished check chain, every class that was sent is loaded together. The benefit is the failed attempt that stops at class two and therefore never receives class three, runtime-post, or the native image.

> **Measure — One check class per token**
>
> - What: the server releases the next check only after the current token is consumed.
> - Why / attack vector: an attacker who is still inside our loader and fails early does not receive the rest of the catalog in that run.
> - Limitation: a completed run holds the classes in Metaspace. A custom client with a seat can request each class in order and ignore the results.



## Checks

Each class implements one interface and returns a `Signal` (id, weight hint, evidence map). The weight hint is advisory. The server's table is authoritative.


| Class            | Evidence                                                                                                                                                                                                                     |
| ---------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Agent probe      | `-javaagent`, `-agentpath`, `agentlib`. Argument text is a score. It does not by itself stop delivery.                                                                                                                       |
| Debug probe      | `Xdebug` in the argument list. Argument text is a score.                                                                                                                                                                     |
| Instrument probe | `sun.instrument.InstrumentationImpl` already loaded. This is a hard deny.                                                                                                                                                    |
| Listen probe     | A JDWP listen socket. `jdwp` or `Xrunjdwp` on the JVM command, a JDWP thread, or a JDWP stack frame. The agent threads are often invisible to `Thread.getAllStackTraces`, so the command is the socket. This is a hard deny. |
| Frame probe      | A stack frame whose class is `sun.instrument`, `java.lang.instrument`, Byte Buddy, or `InstrumentationImpl`, or whose method is a retransform. A class that merely contains those letters is not a hit. This is a hard deny. |
| Dump-flag probe  | `PrintClassHistogram`, heap-dump flags, known dump-tool markers in the argument list.                                                                                                                                        |
| GC-flag probe    | `verbose:gc` and the `PrintGC` family.                                                                                                                                                                                       |
| JVM identity     | vendor, version, and a hash of runtime files when the process can read them.                                                                                                                                                 |
| Preloader digest | digest of the on-disk preloader, for comparison with the release row.                                                                                                                                                        |


Argument text other than a JDWP listen socket stays a score of 10, recorded once per session. A loaded instrumentation class, a JDWP listen socket, or an agent frame is a hard deny: the server does not send the native image and records a tamper violation. Runtime-pre also appends its own report beside whatever the check class returns, so a smoke check cannot hide those facts while our loader is the code that is running. That report adds `trace=true` when Linux `TracerPid` for this process is not zero. On Windows the line stays false. A thread named Attach Listener is not a signal: a stock Java 25 process starts that thread on its own, and the thread has no Java stack while a tool is using it. `findLoadedClass` cannot see a bootstrap-loaded agent on a default Java 25 server, because the lookup is blocked. The prologue's module walk is what sees `instrument.dll` and `jdwp` inside this process.

Runtime-pre MACs its own class bytes with `K_session` and the server nonce from the hello (`nonceS`). The MAC is `HMAC-SHA256(K_session, nonceS || material)`. `material` is the class files of the runtime-pre jar, sorted by binary name, each as a 16-bit name length, the name, a 32-bit byte length, and the bytes. The server recomputes that MAC from the release jar. A mismatch, or a missing MAC on the request that would release the native image, is a hard deny. A replaced client can still invent a MAC. The prologue measurement is what stops that client from receiving the product key.

> **Measure — Runtime observations as signals**
>
> - What: small classes that describe the JVM they see.
> - Why / attack vector: common instrumented launches become score and history on the seat, during the window where our code is still running.
> - Limitation: removable, forgeable, and blind to external memory reads. They are not gates.



## Forbidden in this module

- `Unsafe`, HotSpot flag writes, `gHotSpotVMStructs`, `libjvm` parsing.
- Turning bytecode verification off. That change helps anyone injecting stubs and shows up in crash logs. Old V3 loader did. This does not.
- JNI and native image handling.
- Keys, tokens stored in statics, system properties.
- A local `if` that stops the server or deletes files. The class returns. Runtime-pre sends the signal. The server answers with the next state.

Attach-listener hardening, if it is attempted at all, is native code in `[07-native-loader.md](07-native-loader.md)`, version-gated, best-effort, and never a condition for loading the product.

## Watchdogs

A check class may expose a `sample()` method the heartbeat can call again. Runtime-pre holds the references. Missing samples are a signal (the heartbeat stopped, or the method was patched to a constant). The server already treats a missing heartbeat as a violation, so the watchdog is a richer heartbeat, not a second police thread with its own verdict.

## Obfuscation

Each check is built so it can be streamed as its own class. The jars are plain class files. The public `Check` method names that runtime-pre calls stay as written, same as the JNI name on runtime-post.

## After the last check

The server moves to `RuntimePost` and sends `NativeEntry`. That class is specified in `[14-runtimes.md](14-runtimes.md)`, not here. This module does not link it.
# 15 - Hardening Report

> Part of the **Seraphim v3** design set. This document is the analysis that produced the hardening pass. It does not change the remediation ceiling in [`00-overview.md`](00-overview.md).

The controls in the build list are in the tree, except item 9. Item 9, a Java obfuscator, was tried and removed. Streamed class files stay plain. The table under "Baseline" is the tree that analysis started from. It is not the current tree. Current behavior is in the numbered docs, especially [`03-protocol.md`](03-protocol.md), [`05-preloader.md`](05-preloader.md), [`07-native-loader.md`](07-native-loader.md), and [`08-hwid-and-attestation.md`](08-hwid-and-attestation.md).

## Ceiling

The response to a bad run stays inside the ceiling:

- Refuse to load, or disable the already-loaded plugin in memory.
- Suspend the seat on the server.
- Log and score.

Out, including where an older note suggested them: deleting or encrypting the jar, stressing hardware, a kernel driver, a hypervisor of our own, patching another process, scanning unrelated files, turning bytecode verification off, `Unsafe` walks of HotSpot, and any punch through into other plugins. A control that only works if we do one of those is not a control we will ship.

## Baseline this analysis started from

Verified against the files at the time, not against the older docs. The rows below describe that baseline. They are not a description of the current tree.

| Fact | Where |
| --- | --- |
| The public jar's protection code is the preloader. It speaks `READY`, a checksum, and a license. The response is a big-endian `uint32` length and that many bytes. `Load` defines them. | `preloader/.../Bait.java`, `Load.java` |
| That hop has no signature and no pin. `HttpURLConnection` follows redirects by default. The real channel turns redirects off. | `Bait.java` does not call `setInstanceFollowRedirects`. `HttpChannel` does. |
| The real channel starts in runtime-pre. TLS is pinned except literal host `127.0.0.1`. Handshake is X25519, Ed25519, HKDF-SHA256, AES-256-GCM, single-use tokens. Token TTL is 60 seconds. | `HttpChannel.java`, `Pin.java`, `docs/03-protocol.md`, `crypto.ts` |
| `Pin.tls()` is 16 bytes of `0x03` and 16 bytes of `0x05`. It does not read `/seraphim-identity.pin`. `Pin.identity()` does. A build without that resource verifies Ed25519 against 16 bytes of `0x07` and 16 bytes of `0x09`, which fail-closes real signatures. The TLS pin fail-closes every real certificate too, so a public host only works after someone replaces `Pin.tls()`. | `Pin.java` |
| `K_session` decrypts check classes, `NativeEntry`, and heartbeats. `K_native` decrypts the SRPH body. Java writes zeros over its `K_native` and keeps `K_session`. | `SessionRunner.walk`, `machine.ts` `sealNativeImage` |
| The prologue is clear in the frame. The server seals the body only. Java holds that frame after the stage open. | `machine.ts` `sealNativeImage`, `docs/03-protocol.md` |
| The prologue imports `bcrypt`, does its own X25519, checks Ed25519 over the native transcript, unwraps `K_native`, calls `defineClass`, and wipes. It hashes the transcript. It does not hash its image. It does not read a debugger. | `native-prologue/prologue.c` |
| The server wraps `K_native` when the native-hello token is the live `NativeDelivery` token for that seat. No measurement is required. | `service.ts` `handleNativeHello` |
| The stub DLL is written only after the check chain, because `System.load` needs a path. The image is not written. The file is not removed. Linux `memfd` exists on the stub's non-prologue path. The Windows path maps the prologue with `VirtualAlloc`. | `StubInstall.java`, `NativeBundle.java`, `native-stub/src/lib.rs`, `pe.rs` |
| Java checks read JVM arguments. Agent and JDWP weigh 20 in the `Signal`. Dump flags weigh 10. GC flags weigh 5. The preloader digest weighs 0. The server stores evidence as text and does not read those weights. | `security/.../checks/runtime/`, `PreloaderDigestProbe.java`, `service.ts` `handleStage` |
| The known-JVM list is empty, so every hello records `unknown-jvm` at weight 20, summed for the license. Suspend is sum >= 100. Five hellos reach it. | `crypto.ts`, `production.ts` `record` |
| A honeypot line in the bait body weighs 100 and still returns runtime-pre. | `service.ts`, `docs/10-deception-and-telemetry.md` |
| A heartbeat answer of `disable` unregisters the plugin in the Paper sample. Silence does not. Redis drops the live row after 900 seconds and does not suspend the license. | `SessionRunner.heartbeats`, `SamplePlugin.java`, `production.ts` |
| `SessionRunner.walk` returns on a null token without wiping `K_session` and without calling `disable`. Lines 107–109. `docs/09-key-management.md` says that path wipes. | `SessionRunner.java` |
| Country, IP, and hardware blacklist share one function. A hit sets `valid: false` on verify and on heartbeat. Seraphim hello treats that as "no session." Seraphim heartbeat treats that as `disable`. | `shared-verification.ts` `checkBlacklist`, `verify.ts`, `heartbeat.ts`, `production.ts` |
| The watermark is unused constant-pool HMAC slices under the literal key `seraphim-mark`, plus, on a full mark, a private `()V` method nothing calls. | `watermark.ts` |
| No Java obfuscator was wired. | `docs/11-tech-stack.md`, `docs/13-roadmap.md` |
| `define_class` in the stub rejects a class longer than 4096 bytes. The prologue's plaintext buffer is the same size. That cap is the baseline; the current tree allows a product jar of at most 16MB. | `native-stub/src/jni.rs`, `prologue.c` |

`docs/02-threat-model.md` already accepts an on-path replacement of the first blob, and a dump after `defineClass`. This report closes the first for an honest jar. It does not claim the second can be closed.

## Where the existing plan overclaims

The plan at `harden_java_and_native` is the right shape for the honest jar and for a debugger that is still running our prologue. One sentence in it is false, and the rest of the design has to live with that.

The prologue is cleartext in the SRPH frame. The server already has those bytes. A client that saved them can SHA-256 the saved copy and put that digest in the hello. The server, comparing the digest to the prologue it sent, will match. `K_native` is wrapped. The running pages can be anything.

A self-hash stops a patch that forgets to lie: an `int3` left in `aes_open`, a hook that edits a measured page, a corrupted mapping. It does not prove the measured pages are the pages executing. Binding that digest into HKDF has the same limit. The liar feeds HKDF the original digest and gets the same key the server derived.

That is why a later round in the simulation does not stop on "the hash matched."

## Revised control, in one picture

```mermaid
flowchart TD
  bait["Bait body signed, TLS pinned, redirects off"] --> pre["Preloader verifies, then defineClass"]
  pre --> java["Structured evidence, server weight table"]
  java --> gate{"Hash of sent prologue matches, and the sample is not high-confidence debug"}
  gate -->|no| deny["No K_native. Seat suspended on a high-confidence hit"]
  gate -->|yes| define["Unwrap, defineClass, wipe"]
  define --> beat["Heartbeat carries a fresh sample. Silence suspends the seat"]
  beat --> ticket["Unmodified product methods require a ticket the heartbeat refreshes"]
```

The hash comparison is a filter on our own binary. The seat, the watermark, and the ticket are the filter on a client that replaced that binary.

## Attack-by-attack

Each block is the attack, the bytes or control point it needs, the control worth adding, and the limit. Weights below are the server's table. A `Signal` field on the client is a hint. The server ignores it today, and it should keep ignoring it as authority.

### On-path replacement of the bait blob

**Attack.** A paying customer runs the shipped jar. Someone on the path replaces the length-prefixed body. `Load` defines whatever arrives. Runtime-pre's pin never runs, because runtime-pre was the thing replaced. No seat is required on the attacker's side. The customer has a seat.

**Control point.** `Bait.payload` and `BytesLoader.defineClass`. Redirects, because the bait client follows them and the real channel does not.

**Control.** The bait response becomes `uint32` length, body, 64-byte Ed25519 signature over the body. The preloader verifies with the same 32-byte identity pin runtime-pre already uses, and only then defines. For any host other than literal `127.0.0.1`, the preloader pins the TLS SPKI and refuses a redirect. A bad signature, a bad pin, or a redirect is a failed load. The dumb checksum stays in the request so the jar still looks like the costume.

No X25519 in the public jar. The signature is enough. The pin has to be a real SPKI loaded the way `Pin.identity()` loads its resource. Shipping `Pin.tls()`'s `0x03`/`0x05` constant, or deleting the check so HTTPS will connect, reopens the hop.

**Limit.** A customer who runs a patched preloader has stripped the check. That customer is in the custom-client case below. This control is for the honest jar.

> **Measure — Signed bait, pin before defineClass**
> - What: Ed25519 over the bait body, SPKI pin off loopback, redirects off, no handshake in the public jar.
> - Why / attack vector: an on-path attacker can no longer choose the class an honest `Load` defines.
> - Limitation: the verify is visible and patchable. It protects the customer who did not patch it.

### Custom client with a valid seat

**Attack.** The attacker owns a seat, ignores the preloader, and speaks `/seraphim/hello`, `/seraphim/stage`, and `/seraphim/native`. They skip every Java check. They report a clean environment. The token machinery lets them walk in order. `handleNativeHello` wraps `K_native` because the token is valid.

**Control point.** `handleNativeHello` and `advance`. The clear prologue bytes in the frame they can hash without calling them.

**Control.** There is no client report that distinguishes this program from our prologue, once it sends the bytes our prologue would have sent. The server still owes a valid seat the product. Pretending otherwise produces a check the attacker answers from the saved prologue.

What the server can do:

- Spend a seat on the strong fingerprint, as it does now. A forged fingerprint spends a real seat until staff clear it.
- Watermark the class for that license before the seal, as it does now, and keep the mark-to-license row.
- Suspend that seat when a run that is still our binary reports a high-confidence hit, or when heartbeats stop.
- Refuse the next release to a suspended seat. The dump is one build.

Java evidence stays useful only while our cursor is the thing running. A replaced client lies. The plan's line that the prologue hash stops that client is the overclaim above.

**Limit.** One honest-looking walk yields one watermarked build. That is the same information result as a dump during `defineClass`. Revoke raises the price of the next one. It does not pull the bytes back.

### Patch the prologue, report the original hash

**Attack.** The attacker lets our prologue start, or patches the delivered pages, and needs `K_native` before `aes_open`. The classic form reports the digest of the bytes the server sent while executing different bytes.

**Control point.** The mapped image between `map_image` in `native-stub/src/pe.rs` and `aes_open` in `prologue.c`. The stub also writes a 12-byte jump trampoline into that mapping. A hash that includes the trampoline will never match the file the server sent. The measured range has to be the sent prologue, and the trampoline has to live in its own allocation outside that range.

**Control, first layer.** Before the hello, and again immediately before unwrap, the prologue hashes the sent prologue range. The digest and the debug sample are in the native-hello transcript, under the Ed25519 signature, and in the HKDF salt beside `ephC || ephS || nonceS`. The server's expected digest is the prologue it stored for that release. A mismatch does not wrap `K_native`. An empty digest does not wrap.

This layer fails the attacker who patched a measured page and did not also replace the hash. It fails a software breakpoint left in the measured range. It does not fail the attacker who returns the saved digest.

**Control, second layer.** High-confidence debug samples, taken at the same moment as the hash, also refuse the wrap and suspend the seat. Samples and the lie are in the next section. A patch whose only purpose is to force a clean sample is the same lie as the hash lie, and falls through to the seat and the watermark.

**Limit.** A function that returns the original digest, and a sample that returns "clean," receives the key. State that in `docs/07-native-loader.md` when this is built. Do not describe the digest as proof the mapped pages ran.

> **Measure — Unwrap bound to the sent prologue**
> - What: the server wraps `K_native` only when the hello's digest equals the prologue in the release row, and the sample is not a high-confidence debug hit.
> - Why / attack vector: in-place patches and software breakpoints that leave the measured bytes dirty fail closed inside our binary.
> - Limitation: the digest of a clear prologue can be computed from a saved copy. A liar who sends that digest is the custom-client case.

### Debuggers

The prologue reports. The server decides. A slow machine must still load, so timing is a score and never a hard deny.

| Debugger | Precondition | What a sample inside our process can see | Server action while our prologue is the reporter |
| --- | --- | --- | --- |
| Startup `-javaagent` / ByteBuddy / retransform | Agent is in the JVM before the plugin runs. Seat may be honest. | `InstrumentationImpl` loaded, or `java.lang.instrument` frames. Argument strings already weigh 20 and are ignored. | Hard deny for the native image. Suspend the seat. |
| JDWP | `-agentlib:jdwp` or a listen socket. | The argument, a JDWP socket, `libjdwp` in the process modules. | Hard deny. Suspend. |
| Frida | Gadget or agent injected. | A module whose name contains `frida`, or a patched prologue page caught by the hash. A renamed gadget with a lying hash is the custom client. | Hard deny on the module name or a dirty hash. |
| x64dbg, user-mode | Debugger attached to the process. | `BeingDebugged`, `NtGlobalFlag`, a debug port. These are patched by hide tools. | Hard deny when the flag is set. Absence is not a pass. |
| Hardware breakpoints | `Dr0`–`Dr3` on `aes_open` or `defineClass`. No bytes change, so the hash stays clean. | `GetThreadContext` on our own threads. | Hard deny. Suspend. |
| Scylla | Dump tool, often beside a debugger. | A module name if it is loaded in the process. An external reader has no module. | Module name is a hard deny. An external reader is the dump residual. |
| `ptrace` / `TracerPid` | Linux, someone traced the process. | `/proc/self/status` `TracerPid`, and a failed `PTRACE_TRACEME` that we treat as a sample, not as a lock we need to hold. | Hard deny on the Linux image. |
| Kernel debugger or a hypervisor that hides `BeingDebugged` and the debug registers, and does not patch our pages | The attacker owns the machine. | Nothing reliable. | Accepted residual. The watermark and the seat are the response. |

Do not call `CheckRemoteDebuggerPresent` and treat a zero as clean. Hide tools clear it. Do not make a timing delta a hard deny. A loaded Paper server fails that test on a bad tick.

Attach-disable via `HotSpotDiagnosticMXBean.setVMOption` stays out. The old notes already say the write is often denied. A startup agent is already inside. Reading "is an agent present" is the signal. Writing the flag is not.

HotSpot flag writes stay out of this revision. `docs/07-native-loader.md` already confines them to a tested Java 21 layout, forbids clearing bytecode verification, and ships none. Leave that as written.

> **Measure — High-confidence debug sample gates the wrap**
> - What: PEB flags, debug registers, known module names, JDWP, an installed agent, and on Linux `TracerPid`. The server's table marks those as hard denies. Timing is a low score.
> - Why / attack vector: the common user-mode tools either change a measured byte, set a debug register, or load a named module, while our prologue is still the code that reports.
> - Limitation: a hypervisor that does not patch and that virtualizes the debug registers is invisible. A reporter that has been patched to return clean is the hash-lie case.

### Dumps

**During `defineClass`.** The prologue decrypts into `plain` and passes that pointer to the stub, which copies it into a Java array and then zeros the array. Metaspace keeps the class. An external reader of an unmodified image, in that window, gets the bytes. No check inside the process sees a reader that is outside the process. This is an accepted residual.

**After, from Metaspace.** The class stays for the life of the loader. Wiping `plain` does not unload it. The answer is the watermark and a suspended seat, plus later classes that a dead session never receives.

**The stub file.** `StubInstall.materialize` writes `seraphim-stub.dll` or `libseraphim-stub.so` under a temp directory and never deletes it. The file is the mapper, not the product. It is still a copy of native code we did not need to leave behind, and it is the `System.load` injection point in the next section.

**`K_session` on the heap.** A dump of the holder decrypts checks, the stub class, and heartbeats. It does not open the SRPH body. That split is already correct. Keep it. Do not spend a white-box scheme on `K_session`.

**The native-hello token.** A Java dump during `NativeDelivery` contains the token. `handleNativeHello` will wrap `K_native` for whoever presents it with their own X25519 key. The token TTL is 60 seconds. That shortens the window. It does not remove it. The attacker who does this is again the custom client, for one token lifetime, on a seat we can suspend after the fact. The watermark is already on the class they decrypt.

> **Measure — Plaintext window stays one defineClass**
> - What: decrypt, define, wipe, in that order, with the debug sample and the page hash taken immediately before the decrypt.
> - Why / attack vector: shrinks the time `plain` exists, and catches a hardware breakpoint that is armed for the decrypt.
> - Limitation: a reader that does not patch and does not leave a debug register still copies `plain` or the Metaspace result.

### Heartbeat, replay, skip, forged evidence

**Kill `seraphim-heartbeat`.** The thread is a daemon. Stopping it stops the `disable` path. The plugin keeps serving. The server does not suspend, because suspend happens inside `record`, and silence never calls `record`. The live Redis row expires at 900 seconds. The class remains.

**Control.** The server treats a `Running` session with no accepted heartbeat for 30 seconds as a missed lease. That is ten missed 3-second beats, long enough for a bad tick, short enough that a killed thread does not cover a useful play session. The lease suspends the seat. Weight is recorded once per session, not on a timer that can stack past 100 by itself.

A suspended seat does not unload a class whose heartbeat thread is already dead. The in-process half is a ticket. At delivery, the product class that was watermarked also receives a short-lived value the heartbeat refreshes. Methods that matter mix that value into data they already use. A stale or missing ticket makes those methods return without doing the plugin's work. The check does not throw, does not touch the disk, and does not alter a call that has a fresh ticket.

**Limit of the ticket.** A careful edit that removes the mix produces a working method. That edit is the same capability as holding the dumped class. The ticket's job is the unmodified class after the thread dies. The edited class is the dump residual, and the watermark on the pre-edit bytes is how the seat was chosen.

**Replay.** Single-use nonce, counter, 60-second expiry. Replaying `NativeDelivery` after `Running` is already terminal. Keep that. The native hello consumes the nonce and does not increment the counter, so the first heartbeat can present the same token once. That exception is already specified. Do not widen it.

**Skip.** A token whose stage or counter does not match is already weight 80 and `Terminal`. Keep that.

**Forge evidence.** `handleStage` stores `lastEvidence` and never scores it. An agent probe can return weight 20 forever and the seat will not move. The server has to parse a small structured map (id, and the fields in the table below) and apply its own weights. Unknown ids are a low score, once per session. A client that sends `debug=false` while our probe saw JDWP is a mismatch against the release, but a custom client sends false and is already in the custom-client case. The parser exists so that our probes finally have an effect.

| Evidence id | Weight while our loader reported it | Effect |
| --- | --- | --- |
| `jdwp`, `agent-installed` | Hard deny | No native image. Suspend. |
| `debug-register`, `debugger-module`, `tracer` | Hard deny | No `K_native`. Suspend. |
| `prologue-digest` mismatch against the release row | Hard deny | No `K_native`. Suspend. |
| `preloader-digest` mismatch | 40, once per license | Score. Five of them suspend. One does not. |
| `dump-flag`, `gc-flag`, argument-only `agent` | 10, once per license per id | Score. |
| `timing` | 5, once per session | Score. Never a deny. |

### Stolen `K_session`

**Attack.** Heap dump during the check phase, or a neighbor that can read the holder. The attacker wants the product key.

**What they get.** Check classes, the stub, and the ability to forge heartbeats for the remaining token lifetime. `sealNativeImage` uses `K_native`. The holder's other key was filled with zeros at the split.

**Control.** Keep the split. Wipe on every exit from `walk`, including the null-token return, and call `disable` there. A stolen `K_session` still cannot open the body. A heartbeat forged from it keeps the server lease alive only if we let a heartbeat with no in-process ticket refresh the plugin. The ticket is refreshed only in the process that holds the class. An outside heartbeater does not keep the plugin working.

**Limit.** The token for `NativeDelivery`, stolen in the same dump, is enough to request the wrap. That is the custom-client case for one TTL, not a failure of the key split.

### Watermark strip and seat sharing

**Strip.** The mark is two unused Utf8 slices and, on a full mark, an uncalled method. A diff of two seats shows exactly those bytes. Deleting unreferenced constant-pool entries and the uncalled method removes `attribute`'s inputs. The HMAC key is the literal `seraphim-mark` in `watermark.ts`.

**Control.** Keep the pool slices. Add a second mark inside a method that runs, so deleting it changes behavior a decompiler has to repair. Store every mark on `SeraphimWatermark`, which `production.ts` already writes. Match on any surviving mark.

**Limit.** Two copies and a patient editor still normalize a semantic mark. Several marks raise the cost. They are not encryption. A stripped dump with no surviving mark is unattributed. That is the limitation already in `docs/10-deception-and-telemetry.md`, and unused pool strings are the weakest form of it.

**Sharing.** `hwidLimit` on the strong fingerprint is the gate. A forged fingerprint consumes a seat. Staff free it. Do not add a fuzzy match. The old design's partial-HWID tolerance is how one license walks onto a second machine without spending a row. Emptiness of a container fingerprint stays a score, not a deny. Paper in a container looks thin.

### Empty JVM list, and the country blacklist

**Empty list.** `KNOWN_JVM_HASHES` is `[]`. Every hello fails the include-check and records weight 20. `record` sums by license. The fifth successful hello suspends an honest server. `docs/08-hwid-and-attestation.md` says this weight does not suspend. The sum says otherwise.

**Control.** While the list is empty, record nothing. When it has entries, record `unknown-jvm` once per license per distinct hash, weight 20. Restarting the same JVM must not add 20 again. Filling the list is an operator task (Temurin, Zulu, Corretto, and the panel builds you actually see). It is not a hard deny. Panels often cannot read `java.home`. `PreloaderDigestProbe` already treats unreadable as a normal result. Keep that.

**Country.** `sharedVerificationHandler.checkBlacklist` returns `COUNTRY_BLACKLISTED` when Cloudflare's `alpha2` maps to a team country row. `handleVerify` and `handleHeartbeat` turn that into `valid: false`. Seraphim hello then refuses the session. Seraphim heartbeat then disables the plugin. A game server in a datacenter, or a team blacklist meant for a different product on the same Lukittu team, takes the plugin down. `docs/08-hwid-and-attestation.md` says geo never hard-blocks. This path does.

**Control.** Leave `shared-verification.ts` alone so other Lukittu products keep their blacklist. In `production.ts`, a country status on Seraphim hello or heartbeat is an audit row of weight 0. IP blacklist and hardware blacklist stay hard denies. Those are a specific address or a specific fingerprint an operator listed.

Do not let the weight-0 country row accumulate. The JVM-list bug is the pattern: a per-request weight becomes a ban.

### JNI stub path

**Attack.** `NativeBundle.install` decrypts the stub, writes it, and `NativeEntry.load` calls `System.load`. Between the write and the load, the same user can replace the bytes of `seraphim-stub.dll`. `load` only checks that the parent directory name starts with `seraphim-stub` and that the file name is exactly `seraphim-stub.dll` or `libseraphim-stub.so`. A caller who reaches `load` can also pass any other path that meets those two checks. The loaded DLL is the code that receives the image, the token, the pin, and the `defineClass` callback.

**Control.** On Linux, put the stub on a `memfd` and load that. If `memfd` or the load fails, stop. Do not fall back to a file. The image stays unwritten, which is already true. On Windows, `System.load` needs a path: create the file with a restrictive ACL, write, hash the bytes on disk against the bytes just decrypted, load, delete. A hash miss does not call `load`.

**Limit.** The same user can suspend the thread between the hash and `load`. That user can already debug the process. The file controls are there for a leftover DLL and for a different local user. They are not a boundary against the process owner. The old Rust loader's rule, fail closed rather than write plaintext, applies to the product image (already held) and to the Linux stub (not held).

The stub must not accept a path to the image. `pe.rs` already takes the image as bytes. Keep it that way.

### Time of check against time of use

**Window.** `handleNativeHello` accepts the token, stores the nonce, and returns the wrap. The prologue then decrypts and defines, with no second sample. A breakpoint armed after the hello and before `defineClass` sees `plain`. A software breakpoint dirties a measured page if we hash again immediately before `aes_open`. A hardware breakpoint does not dirty a page. The debug-register sample has to be in that second look, not only in the hello.

**Second window.** The nonce is consumed at hello. An attacker who sent a clean hello can ignore `defineClass`, keep the 192-byte response, and unwrap in another program with the X25519 secret they generated. If they generated that secret, they are not our prologue. Local checks after the response cannot bind them. The wrap is theirs. Watermark and seat, as in the custom-client case.

**Control.** Re-sample and re-hash immediately before unwrap, then decrypt, define, wipe, with no call between the sample and the decrypt other than the decrypt itself. Refuse locally if the second sample is dirty, even if the server already wrapped, and wipe the key. The server-side refuse still matters for the hello that was dirty to begin with.

**Limit.** The second sample is inside the same patchable prologue. A prologue that skips it unwraps anyway. A reader that does not patch still sees `defineClass`.

### What we will not do, even where it would be harder to attack

- Damage or encrypt files, including the plugin jar. v2's self-destruct stays out.
- A driver, a hypervisor, or code in another process, to see a debugger that hides from user mode.
- Disable bytecode verification, raise verifier limits, or ship unverifiable classes. That helps the injector.
- `Unsafe`, `gHotSpotVMStructs`, or writing VM flags from Java. Native flag writes stay the future, version-gated, best-effort item in `docs/07-native-loader.md`, and they are not this revision.
- White-box cryptography. There is no static product key in the client. The key that matters is wrapped per session by the server. White-box folds a key into a cipher so a memory scan does not see a discrete value. It does not stop a patched prologue from receiving a wrap and opening it. Published white-box schemes break. Adding one would be a second crypto implementation to audit, for an attack the session key already avoids.
- A second AEAD. ChaCha20-Poly1305 was the old optional cipher for machines without AES-NI. AES-256-GCM is correct on those machines, and heartbeats are small. Two openings mean two places to get a nonce wrong.
- A second native loader whose job is to unpack this one. The stub maps. The prologue decrypts. Stop there.
- Commercial virtualizers as a dependency of the design. A later wrap must not change `NativeEntry`'s calling convention. The gates above have to hold with the wrap absent.
- Hard geo denies, timing denies, and an empty JVM allowlist that still emits weight.
- Server-side feature stripping. The loaded class is the product. The ticket refuses to run when the lease is dead. It does not leave half the plugin on the server during an honest session.
- Scanning the disk for tools, reading other plugins, or screenshotting the host.

## Simulation

Method: red states the attack, the precondition, and the bytes or control point. Blue states the control and the file that would hold it. Red tries the bypass. A branch stops only when the remaining bypass is one of the three residuals: a hypervisor or other external reader copying an unmodified image during `defineClass`; a break of X25519, Ed25519, or AES-256-GCM; a compromise of the control plane. Anything easier gets another control.

### Round 1 — replace the bait body

1. **Red.** No seat. The customer is honest and runs the shipped jar. The attacker replaces the bytes after the `uint32` length, or answers a redirect `HttpURLConnection` will follow. Control point: `Bait.exchange` into `Load.start`, which calls `defineClass` on the result.
2. **Blue.** The preloader verifies an Ed25519 signature over the body with the pinned identity key, and pins the SPKI off loopback. Redirects are disabled. A failure does not define. Files: `preloader/.../Bait.java`, `Load.java`, and a pin resource loaded the way `runtimes/.../Pin.identity` loads today. The server side is the bait route that already returns the runtime-pre blob (`control-plane/apps/web/src/lib/seraphim/service.ts`).
3. **Red, bypass.** Patch the new verify out of the customer's jar, or replace `Load` entirely, and define an attacker-chosen class.
4. **Blue, next control.** That jar is no longer the honest customer. The attacker still needs a seat to walk the real machine, because the class they defined is not the product. The product is sealed under `K_native`, which the bait body does not contain. This bypass leaves the round and becomes round 2. The honest jar is done: a fake server cannot sign the body without `K_id`, and stealing `K_id` is the control-plane residual.

The costume checksum stays. It is not this control.

### Round 2 — a valid seat that does not run our checks

1. **Red.** Valid seat, no debugger required. A new program performs the runtime-pre handshake, walks `/seraphim/stage` in order, ignores evidence, and sends `NHLO` with its own X25519 key and the `NativeDelivery` token. Control point: `handleNativeHello`, which wraps `K_native` for a valid token. The clear prologue in the frame supplies the digest the server expects, if a digest is required.
2. **Blue.** The hash gate does not apply, and saying it does would be the overclaim. The seat is the capability. The class is watermarked for that license before `sealNativeImage`. The strong fingerprint spends `hwidLimit`. Files: `watermark.ts`, `machine.ts` `personalized`, `production.ts` `record`, Lukittu's existing seat cap. High-confidence evidence is not expected from this client. Absence of our probes is not a signal we can enforce, because a honest walk's probes are also just bytes this client can send.
3. **Red, bypass.** Run once, keep the decrypted class, share it, stop talking to the server. Diff two seats and delete the unused Utf8 slices and the uncalled method so `attribute` misses.
4. **Blue, next control.** Marks also sit inside methods that run, and any one surviving mark still maps to the license in `SeraphimWatermark`. The shared class is one build. The seat is suspended when staff match a mark, and the next release is a new wrap and a new image. A full normalize of every mark is the editor who already has the plaintext class. That plaintext is the dump residual: they hold the bytes a `defineClass` reader would hold. Getting there did not break AES-GCM. They opened a wrap the server issued to their seat, which is the same end state as reading `plain`.

The branch stops on that residual. Further client-side checks would be more bytes for this program to forge. Not added.

### Round 3 — patch our prologue and lie about the hash

1. **Red.** Valid seat. Our image is delivered. The attacker patches pages after the map and before unwrap, and the hello reports the digest of the original prologue. Precondition: they can write the mapped image. They do not need a hypervisor. Control point: the digest field on `NHLO`, checked in `handleNativeHello`, and `aes_open` in `prologue.c`.
2. **Blue.** The server mixes the digest of the stored prologue into the wrap's HKDF salt and refuses a different digest. The prologue hashes the mapped range immediately before `aes_open`, excluding the trampoline, which moves to its own allocation in `native-stub/src/pe.rs`. A dirty page derives the wrong key and the body does not open. A high-confidence debug sample in that same look refuses locally and the server suspends.
3. **Red, bypass.** Replace the hash function with `return original_digest`, and the sample function with `return clean`. HKDF matches. The wrap opens. No debug register is set, because they patched instead of breakpointing.
4. **Blue, next control.** This is round 2's client, wearing our process. The body they open was watermarked for the seat. The lease in round 4 still applies if they keep the process. No further local check is added on this branch. A check beside the one they replaced is another function for them to replace. The remaining way to read an unmodified image without patching it is an external dump during `defineClass`, which is the other residual, handled in round 4. The way to forge the server's signature on a different prologue is `K_id`, the control-plane residual.

The branch stops. The hash gate stays in the build because it catches the patch that does not lie. It is not this attacker's end.

### Round 4 — debug, dump, kill the heartbeat, forge, inject

1. **Red, four concrete attacks.**
   - **User-mode debugger.** Valid seat, x64dbg or a hardware breakpoint on `defineClass`, or JDWP from startup, or Frida under its own module name. They want `plain` or the Metaspace class. Our prologue is still the reporter.
   - **External dump.** Valid seat, a hypervisor that does not patch and that hides `BeingDebugged` and the debug registers. Control point: the buffer in `define_class` (`native-stub/src/jni.rs`) during the copy.
   - **Kill the heartbeat.** Valid seat, product already defined. Stop the thread named `seraphim-heartbeat`. Control point: `SessionRunner.heartbeats`. The plugin keeps its listeners. Optionally keep the server lease alive by forging heartbeats with `K_session` and the current token, both of which sit on the Java heap.
   - **Stub swap.** Same user, after checks passed. Replace `seraphim-stub.dll` between `Files.write` and `System.load`. Control point: `StubInstall.materialize` and `NativeEntry.load`.
2. **Blue.**
   - Debugger: the second sample in `prologue.c` sees the debug registers, the PEB flags, or the module. `handleNativeHello` does not wrap, and `production.ts` `record` suspends. JDWP and `InstrumentationImpl` are the same deny from the Java evidence parser in `service.ts` `handleStage`, so the image is never sent. Argument-only hits stay weight 10 and do not suspend alone.
   - Dump: no in-process control. Watermark already applied in `personalized`.
   - Heartbeat: a 30-second lease in the heartbeat route suspends the seat once per dead session. The product methods, edited at watermark time in `watermark.ts`, require a ticket that only the live thread refreshes. A forged heartbeat from a stolen `K_session` does not refresh the ticket inside the process. `K_session` still cannot open the body (`machine.ts` `keyFor`).
   - Stub: Linux loads a `memfd` and fails closed (`native-stub/src/lib.rs` already has the `memfd` path for the other image). Windows hashes the file against the decrypted bytes, loads, deletes. `NativeEntry.load` keeps the path check.
3. **Red, bypasses.**
   - Hide `BeingDebugged` and use a software breakpoint. The page hash before `aes_open` fails and the local wipe runs. Then use a hardware breakpoint only. The debug-register sample refuses the wrap.
   - Then hide the debug registers from `GetThreadContext` as well, and do not patch. The sample is clean, the hash matches, the copy in `define_class` is readable from outside.
   - For the heartbeat: nop the ticket mix inside the defined methods and keep serving. That edit needs the plaintext method bytes.
   - For the stub: suspend the thread between the hash and `System.load` and swap the file anyway. That is the process owner, who can also read `plain` once the real stub runs.
4. **Stop.**
   - The debugger branch's remaining bypass is the hypervisor that hides the user-mode samples and does not patch. Accepted residual.
   - The heartbeat branch's remaining bypass is editing the defined class, which requires the bytes from that same dump. Accepted residual. The lease still suspends the seat, so a restart does not get a new wrap.
   - The stub branch's remaining bypass is the process owner, who is the dump residual once the real image runs. A different local user does not get a DLL to swap in, and does not get a leftover file.
   - Replay and skip were not given a new hole. Existing token checks in `machine.ts` `advance` and `acceptHeartbeat` already end those in `Terminal` at weight 80. Forged evidence is answered by the parser in this round; a fully forged clean report is round 2.
   - Breaking the signature on the native hello, or opening the body without the wrap, is the cryptographic residual. Not reached by any bypass above.

Null-token exit and the country deny are not attack successes. They are honest-customer failures. Round 5 is their fix, so they are not left as a way to disable a paying server or to leave `K_session` resident.

### Round 5 — honest server taken down, and the key left behind

1. **Red.** Valid seat, no debugger. Restart the server five times on a normal JVM. Or place the machine in a country the team blacklist already contains for another product. Or produce a stage message whose token is null while the state is still a live state, and look at the heap. Control points: `KNOWN_JVM_HASHES` plus `production.ts` `record`; `checkBlacklist` reached from `production.ts` `verify` and `licenseStillValid`; `SessionRunner.walk` lines 107–109.
2. **Blue.** Empty allowlist records no weight. A non-empty list records `unknown-jvm` once per license per hash. Country status on the Seraphim routes is weight 0 and is not `valid: false`. IP and hardware blacklist stay hard denies. A null token wipes `K_session` and calls `disable`, matching the other exits in `walk`. Files: `crypto.ts`, `service.ts`, `production.ts`, `SessionRunner.java`. `shared-verification.ts` stays the Lukittu behavior for non-Seraphim routes.
3. **Red, bypass.** Invent a new JVM hash per hello once the list is filled, and accumulate weight 20 toward 100. Or send a hardware identifier the operator blacklisted, and expect the country exception to cover it.
4. **Blue, next control.** The once-per-hash rule makes a new hash a new score, and five distinct unknown hashes should suspend: that is five different runtimes on one license, which is the sharing case, not a restart. The hardware blacklist stays a hard deny on purpose. Neither bypass is easier than the residuals in a way that wants more client code. An operator who fills the list with the hashes they actually ship avoids the five-hash case for real customers.

This round stops. The remaining "bypass" of a country score is to be in that country. That is no longer a deny.

## Measures to adopt, and measures to reject

From the old design set. One line each. "Already held" means the current tree does it and this revision keeps it.

| Old measure | Decision | Why |
| --- | --- | --- |
| Pin and Ed25519 in every stage, including the preloader | Adopt | The honest jar currently defines an unsigned body. A signature stops a fake server feeding that jar. |
| Rust in-memory loader | Already held | `native-stub` maps in process. A second Rust loader would be the unpacker the current design refuses. |
| Linux `memfd`, fail closed instead of writing plaintext | Adopt for the stub | The image is already unwritten. The Linux stub is still a temp file. `memfd` is already in `lib.rs` for the other path. |
| Windows whitelist | Already held | `seraphim.windowsAllowed` gates the Windows image in `machine.ts`. |
| Native anti-debug (`TracerPid`, `BeingDebugged`, hardware breakpoints) | Adopt as a wrap gate | These see the common user-mode tools while our prologue is the reporter. A hide that virtualizes them is the dump residual. |
| Self-integrity hash of the mapped image | Adopt, with the lie stated | It fails a dirty page. It does not fail a function that returns the original digest. |
| Mutual verification digests | Adopt as a scored compare | `PreloaderDigestProbe` already reports a digest at weight 0, and the server ignores it. Compare it to the release row. A custom client reports the real digest. |
| `native_proof` | Adopt as the hello's digest, not a new stage | The old proof is the mapped-image hash. `MutualVerify` in the state machine stays unused by the shipped cursor. Do not trust a client that reaches it. |
| Anti-agent, and attach-disable as a signal | Adopt the observation. Reject the `setVMOption` write | An installed agent and JDWP become a hard deny when our loader reports them. The MXBean write is often denied, and a startup agent is already in. |
| Decoy and canary layer | Keep the honeypot. Reject a second decoy stack | `loader-backup.invalid` at weight 100 is the canary. More fake crypto in the preloader teaches the reader to look for the real pin. |
| Heartbeat loss as a violation | Adopt | The old protocol treated silence as terminal. The shipped server does not. A killed thread never calls `disable`. |
| White-box crypto | Reject | No static product key lives in the client. White-box does not bind a server-sent wrap to unmodified code, and the schemes break. |
| ChaCha20 as an optional AEAD | Reject | AES-256-GCM is the one opening. A second cipher adds a nonce bug for no machine that cannot run GCM. |
| System-property ban | Already held | Secrets are instance fields. The null-token path forgets to wipe one of them. Fix the path. Do not revive `seraphim.session`. |

Also adopt, from gaps the old set and the plan both left thin:

- Structured evidence, server weights, once per license per distinct value.
- Empty JVM list emits no weight. Country blacklist does not hard-deny Seraphim routes.
- Ticket in live methods, refreshed by the heartbeat.
- The product body is a jar of at most 16MB. `jni.rs` accepts a class or jar up to that cap. `prologue.c` decrypts into a heap buffer, wipes it, and frees it. A `PK` body is one `ProductLoader.install` call. Checks stay one class at a time. The wrap gate and the lease still apply. The cap is not an unbounded buffer.
- Real SPKI in the pin resource. The `0x03`/`0x05` constant is a fail-closed placeholder, and the fix is to load a real pin, not to delete the check.
- Bait redirects off.
- Delete the Windows stub file after load. Do not leave it for a later dump of the mapper.

## Build list

A later coding pass, in this order. Do not start it from this document's writing.

1. **Honest-jar gate.** Sign the bait body. Verify in the preloader before `defineClass`. Pin TLS off literal `127.0.0.1`. Disable bait redirects. Load a real SPKI. No X25519 in the public jar. A bad signature does not define.
2. **Stop suspending honest servers.** Empty `KNOWN_JVM_HASHES` records nothing. Unknown hashes, once the list has entries, record once per license per hash. Seraphim hello and heartbeat treat country blacklist as weight 0. Hardware and IP stay hard denies. Null token in `SessionRunner.walk` wipes `K_session` and calls `disable`.
3. **Make our own reports count.** Parse structured evidence in `handleStage`. Apply the weight table in this report. JDWP, an installed agent, or a preloader digest that does not match the release row refuses the native image and suspends. Argument-only and timing stay small, and they do not stack per request.
4. **Gate the wrap.** Prologue hashes the sent range immediately before unwrap, trampoline outside that range. Native hello carries the digest and the high-confidence sample inside the signed transcript and the HKDF salt. Mismatch or a high-confidence sample: no wrap, seat suspended. Document the saved-digest lie in `docs/07-native-loader.md`.
5. **Lease and ticket.** No accepted heartbeat for 30 seconds suspends the seat, once per dead session. Watermark pass mixes a heartbeat-refreshed ticket into methods that matter. Stale ticket: those methods return. Fresh ticket: behavior unchanged. Killing the thread stops an unmodified plugin. Editing the methods out is the dump.
6. **Stub file.** Linux: `memfd`, fail closed. Windows: ACL, hash against the decrypted bytes, load, delete. Image stays in memory only.
7. **Watermark in live code.** Keep the pool slices. Add a mark inside a method that runs. Attribution hits if any mark survives.
8. **Product jar.** The native body is a jar of at most 16MB, or one legacy class under the same cap. Checks stay one class at a time. The wrap gate and the lease still apply.
9. **No Java obfuscator.** Considered and not adopted. A rewriting pass that must leave the JNI names and the check method names does not change who receives the class. Streamed checks stay plain class files. The product jar is watermarked per class and defined in memory.
10. **Operator list of JVM hashes.** After item 2, not before. Weight 20 once per unknown hash. Never a hard deny.

Those numbered docs now describe the controls that landed. Item 9 was not adopted. An empty JVM list records nothing. A null token wipes `K_session`. A country blacklist on the Seraphim routes is a weight-0 note.

## Residual

After the rounds, three residuals remain, and they are accepted.

A hypervisor or other external reader that does not patch the image, and that hides user-mode debugger flags and debug registers, can copy the class during `defineClass` and can copy it again from Metaspace. The watermark names the seat. The lease stops an unmodified plugin whose heartbeat died. A rebuilt class without the ticket is that same dump, edited.

Breaking X25519, Ed25519, or AES-256-GCM would let a fake server sign a bait body or open a wrap it was not issued. Not in this design's threat assumption.

A compromise of the control plane, including `K_id` or the release store, issues valid wraps to anyone. Client stages do not recover from that.

A valid seat that speaks the protocol, or that reports the original prologue digest while running different code, receives one watermarked build. That is the dump residual reached through the front door. It is not a fourth hole. The hash gate, the debug sample, and the Java evidence table exist for the attacker who is still running our binary and has not yet replaced the reporter.

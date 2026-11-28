<div align="center">

<img src="assets/seraphim2.gif" alt="Seraphim">

# Seraphim

Enterprise DRM and licensing for Java. Military-grade encryption, deliberate deception, in-memory execution.

</div>



Seraphim is a zero-trust, multi-stage DRM and anti-piracy system from Resonos Studios. I designed it with help from a few experts while I was a developer at Resonos. It is built for a hostile machine, including a paying customer who leaks their own build.

The shipped jar is the preloader. Checks, the native image, and the product are delivered after that, in order, for one license. The channel is military- and enterprise-grade: TLS 1.3, an X25519 key exchange so the shared secret is never sent, Ed25519 for server identity, HKDF-SHA256, and AES-256-GCM. The product key is a separate secret. It is unwrapped in native memory, the jar is defined in-process, and the plaintext is wiped.

Deception is intentional. The preloader is a simple license check on purpose, so a modified copy is easy to spot and cheap to attempt. Honeypots sit on paths a patched client reaches. A changed loader, a debugger, an agent, or a skipped stage revokes that license with a named reason. Later stages are not sent.

## Protection

```text
preloader            on disk. signed bait, loader fingerprint
    |
runtime-pre          TLS 1.3, X25519, AES-256-GCM
    |
security checks      one class at a time, scored on the server
    |
native prologue      C prologue, Rust stub. product key in native memory
    |
product jar          defined in memory, watermarked per license
    |
heartbeat            about every 3s. a miss disables the host
```

Six stages. Only the preloader ships. The rest are sealed and bound to one license. A skipped stage gets no further payload. A completed run gets one watermarked build in memory, held by the heartbeat.

### Preloader (Java)

The on-disk loader. It does a hardware id and a checksum of its own class, and that is the whole public surface. The check catalog, the session stack, and the product are not in the jar. The simple shape is deliberate.

**Working.** It requests the next class. The server returns the body plus an Ed25519 signature. The preloader verifies the signature and pins TLS off `127.0.0.1` before `defineClass`. A bad signature is dropped. The first successful hello stores the SHA-256 of `me/athishh/seraphim/Load.class`. A later hello with a different digest revokes the license as a preloader checksum mismatch, before the product jar is sent.

### Runtime-pre (Java)

The real channel, streamed after the bait check. A patched preloader still has to complete this handshake to receive anything else.

**Working.** TLS 1.3, authenticated X25519, Ed25519, HKDF-SHA256, AES-256-GCM. Each stage uses a single-use token. Replay, skip, or a bad token ends the run. The session key opens checks, the runtime-post stub, and heartbeats. It does not open the product. The product key stays in the native stage. `127.0.0.1` may be cleartext. Every other host is pinned to the certificate in that build.

### Security checks (Java)

One class at a time. The server sends a class, reads the result, and chooses the next class. The catalog stays server-side. No check class holds a key or the product.

**Working.** Scored events include a debugger sample other than zero, a prologue digest mismatch, a changed preloader, a Java agent, a honeypot host in the bait, and a missed heartbeat. Weight 100 revokes and names the cause. A heartbeat lease is recorded only when no earlier cause is already set, so a checksum mismatch stays a checksum mismatch. An IP or hardware blacklist is a hard deny.

### Native (C/Rust)

After the checks, the server sends one runtime-post jar and one sealed Windows image. The prologue is C. The runtime-post jar is exactly `NativeEntry.class` and `stub/windows-x86_64.dll`. `NativeEntry` is the Java handoff. The DLL is a Rust JNI stub. Java forwards the sealed image. It does not decrypt it.

**Working.** The prologue does its own authenticated `POST /seraphim/native`, unwraps the product key in native memory, decrypts the body, and wipes the plaintext after `ProductLoader` returns. The product key is not a Java field. Windows delivery requires `seraphim.windowsAllowed` on the license.

### Product, injected into memory

The customer jar, watermarked per class to that license, up to 16MB. Class bytes are defined in the process. The jar is not written to disk.

**Working.** `ProductLoader.install` links the classes and calls `Seraphim-Entry.enable`. Delivered methods carry a short-lived ticket the heartbeat refreshes. A stale ticket returns before the method runs. Heartbeats are about every 3 seconds. A failed heartbeat disables the host plugin in memory.

### Control plane

Teams, products, customers, and licenses are a fork of [Lukittu](https://github.com/KasperiP/lukittu), vendored as [`control-plane/`](control-plane/) from [athulsib/lukittu-srph](https://github.com/athulsib/lukittu-srph). Seraphim adds the stage machine and the release vault. One app serves both.

<p align="center">
  <img src="assets/lukittu-dashboard.png" alt="Lukittu dashboard" width="780">
</p>

**Seraphim** (`/dashboard/seraphim`) lists the live run: client start, each stage reached, protected jar running, and session stop. Infractions are listed under that, with reason, weight, and license. Start and running are green. Stages are yellow. A revoke is red.

<p align="center">
  <img src="assets/seraphim-events.png" alt="Seraphim events and infractions" width="780">
</p>

Discord uses the same webhook. A stage is a yellow embed. A weight of 100 is a red license-revoke embed that names the cause, then a session-stopped embed.

<p align="center">
  <img src="assets/discord-revoke.png" alt="Discord license revoke and session stopped" width="460">
</p>



## Setup

Build, control plane, identity pins, and a release upload are in the [setup guide](docs/SETUP.md).

## Dev Docs


| Doc                                             | What it settles                                           |
| ----------------------------------------------- | --------------------------------------------------------- |
| [Setup](docs/SETUP.md)                          | Build the client, run the control plane, upload a release |
| [Overview](docs/00-overview.md)                 | Goals and where bytes may live                            |
| [Architecture](docs/01-architecture.md)         | Stages, layout, trust boundaries                          |
| [Threat model](docs/02-threat-model.md)         | Kill chain and what is still accepted                     |
| [Protocol](docs/03-protocol.md)                 | Bait hop, real channel, tokens, lease                     |
| [Backend](docs/04-backend.md)                   | Fork, routes, seats, vault                                |
| [Preloader](docs/05-preloader.md)               | The on-disk loader                                        |
| [Runtimes](docs/14-runtimes.md)                 | Runtime-pre and `NativeEntry`                             |
| [Security stage](docs/06-security-stage.md)     | Streamed checks                                           |
| [Native loader](docs/07-native-loader.md)       | Prologue, debug sample, watermark ticket                  |
| [HWID](docs/08-hwid-and-attestation.md)         | Seats, JVM identity, geo                                  |
| [Keys](docs/09-key-management.md)               | Which key lives where                                     |
| [Deception](docs/10-deception-and-telemetry.md) | Costume, watermark, scores, Discord                       |
| [Stack](docs/11-tech-stack.md)                  | Versions and layout                                       |
| [Design](docs/12-design-patterns.md)            | Module boundaries                                         |
| [Roadmap](docs/13-roadmap.md)                   | The order the tree was built in                           |
| [Hardening](docs/15-hardening-report.md)        | The analysis behind the current gates                     |




## Credits | Devs/Advisors

**Athish** *@ResonosStudios*  
**AkramLZ** *@MakeraGames*  
**Brownie** *@qTechnologies*  
**Micartey** *@jCloak*  
**VishalPJ** *@ResonosStudios*

Dashboard, teams, and licenses are [Lukittu](https://github.com/KasperiP/lukittu), forked as [athulsib/lukittu-srph](https://github.com/athulsib/lukittu-srph).

Logo image: [Jonas Pfeiffer](https://www.jopfe.com/)

## Review
*Can I use this as a ready for production DRM system?*
- No, you are free to use this however you wish, however this version is incomplete, there are still missing features such as linux support for native side, bukkit load, proper obfuscation support for stages. I have moved development to a different version and no longer work on v3, however I have made it easier for you with the given docs.

*Is this uncrackable?*
- Definitely not, there are many holes left in this version of seraphim both accidental & deliberate. However, it is pretty strong for most applications its more than necessary. My intention is not to provide a fully built DRM system but rather publicize a decent version for those who wish to learn.

*Is this the best type of protection?*
- No, but somewhere around the realm of this architecture is where you'll start to hit practical limits related to JVM, stability & customer/host tolerance.

*Why not release the full/future versions?*
- Well in this field as many would know, a big factor will be security through obscurity alongside impressive architecture, there are still alot more advanced concepts you could apply but some of them require the architecture to built rebuilt from scratch which takes alot of time, even with AI coding agents. You will naturally stumble onto some of those concepts just by trying to learn this codebase & its limits, goodluck!
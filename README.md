

<div align="center">

<img src="assets/seraphim2.gif" alt="logo">

# Seraphim v3.0 
Next Generation of Seraphim. The Aim of Seraphim is to be the one of the most secure anti-piracy systems in the Industry in this generation or next.

**Combined efforts of:**

**Athish** _@ResonosStudios_\
**AkramLZ** _@MakeraGames_\
**Brownie** _@qTechnologies_\
**Micartey** _@jCloak_\
**VishalPJ** _@ResonosStudios_

**DO NOT SHARE, HINT, OR TALK ABOUT ANY PART OF THIS DOCUMENTATION TO ANYONE. THIS IS STRICTLY CONFIDENTIAL.**\
I might even consider NDAs for this project in the future 💀

</div>

## General Principles
### Admin Guidelines
- We must not talk about any part, feature, idea, complaint or praise about the system. Do not even hint at its existence.
Pretend this system does not exist. If a question about the loader comes up about compatibility, let me handle it.
No matter how good or how bad the system is, we must not talk about it. This is to prevent any leaks or any potential crackers from knowing anything
about the system. This may sound paranoid but there really are people who are willing to track down any information about a system to crack it.

- Do not talk about the developers of the system.
- Do not discuss the system with friends or other staff members.
- Ignore all queries about the system. If a customer asks about the system, just say that you're not aware of how it works.
or that you're not allowed to talk about it.

### System Design
- The Server must not trust the client at all. Giving it as minimal control as possible. This way, even if the client is compromised, the server
can always just cut off the connection & blacklist the client. (look into [Zero Trust](https://www.hypr.com/security-encyclopedia/zero-trust))
- Mutual Verification of all components. Each component must verify the other components before proceeding. This way, even if one component is compromised, the other components can still verify it.

## Proposed Ideas

<!---## Idea 1
<img src="assets/seraph.png" alt="logo" class="center">

**Why Even make preloader do checks if its useless/really easy to bypass?**
- Its to weed out the faggot buyers who leak loader. They give the loader to someone, that other retard attempts to modify loader & then run with the customer's license key.
We detect it in the primary loader and ban customer. :)

## Idea 2
A very complex, purely security oriented approach.
4 Components (Preloader, security checks, Rust Loader, Plugin)
no more troll oppurtunities
<img src="assets/seraphimv3_2.png" alt="logo" class="center">

## Idea 3-->
Similar to Idea 2, But more control to Server

<img src="assets/seraphimv3_3.png" alt="logo" class="center">

## Components
### Backend
- Consists of a state tracker for each client to see at what stage of the auth they're in.
- Preloader connects to backend with hwid & self checksum, we verify it and then send the Security checker to be loaded.

#### Anticheat
The backend also has an "anticheat" module to make sure the authentication protocol is followed & there is no attempts at reversing.
Ideally this will behave similar to how minecraft anticheats do, based on violations & infractions.

Make sure to inform clients about things not to do to avoid getting banned.

- **Stage Check**: Makes sure the clients followed the correct authentication protocol without skipping stages. (test needed. **block license**)
- **Hash Check**: If checksum verification of components,agents fails, **block license**.
- **Debugger Check**: If debugger is detected, **block license**.
- **Agent Check**: If agent is detected, **block license**.
- **IP Check**: If the client connects from a different IP than the one it was registered with, log it & report to staff.
- **Geolocation Check**: If the client connects from a different geolocation than the one it was registered with, **block license**.
- **HWID Check**: If the client connects from a different HWID than the one it was registered with, **block license**.
- **Session Key Check**: If the client connects with a different session key than the one it was registered with. (test needed. **block license**)
- **JVM Check**: If the client connects with a different JVM than the one it was registered with. (test needed. **block license**)
- **Watchdog Checks**: Observations from the watchdogs on client side. (test needed. **block license**)
- **License Checks**
  - **Blacklist Check**: If the client is in the blacklist.
  - **Expiry Check**: If the client's license has expired.
  - **Validity Check**: If the client's license is valid.
  - **Usage Check**: If the client's license has been used on multiple machines.
- **Experimental Checks**
    - Vishal's idea

### Preloader (JAVA)
Pretty much a loader for the actual Java based loader. Why? its to prevent circulation of even our loader jar in the event
of a server leak or former staffs leaking files. Just having the loader jar will provoke the curiosity in some faggots to atleast
see it in a bytecode viewer. we dont even wanna give them the joy of flexing having our loader.

Acts purely as a simple connection auth plugin. Does not do any security checks by itself. Only security related thing it
includes is a string hwid util. Hence almost no more than basic security equivalent to no loader is handled by it.

Will still be heavily obfuscated to demotivate any wannabe cracker.

**Working**: On load it checks simple hwid & self checksum & sends to server. The server then returns a session key & the Security checker to be loaded.
the session key is put into system properties. (Importance of session key explained later)

### Security (JAVA)
The actual java based loader for our plugin. Verifies session & loader checksum with the backend and then runs all Security checks
& starts the Rust loader.

Idea: Instead of sending the whole security loader as a jar, what if we send individual classes one after the other that verify one part and load the next.
This way, even if the client tries to reverse the loader, they will only get one part of the security loader. Let's say they fail checksum verification (first part),
then they wont even have the rest of the security checks to reverse, they wont know what other checks are there to prepare for them. (consult with devs)

#### Checks:
**Pre:**
  - Verify Session key
  - Verify pre-loader checksum & presence
  - HWID Check (check mismatch on server?)

**Post** 
 - Anti Agent Checks (agentpath, agentlib, javaagent)
 - Anti Debugger & Remote Debugger Checks  (Xdebug,jdwp,Xrunjdwp,jdwp=,suspend)  [Learn more.](https://www.baeldung.com/java-application-remote-debugging)
 - vmDynLibs attach or instrument Check
 - Anti Histogram checks (PrintClassHistogram)
 - Anti Memory Dump Checks (dump, heapdump, hprof, jmap, jhat, jstack, jstat, jinfo, jmap, jps, jstat, jstatd, jvisualvm, jconsole, jmc tools)
 - Anti GC Analysis Checks (verbose:gc, PrintGC, PrintGCDetails, PrintGCTimeStamps, PrintGCDateStamps, PrintHeapAtGC, PrintTenuringDistribution, PrintReferenceGC,
PrintAdaptiveSizePolicy, PrintPromotionFailure, PrintFLSStatistics, PrintFLSCensus, PrintCMSStatistics, PrintCMSInitiationStatistics, PrintCMSAdaptiveSizePolicy)
- Watchdogs to monitor the jvm & other processes.

**Working**: Once the checks are all done, it then connects to the server to get the rust loader.

### Rust Loader
The actual loader for the plugin. This is where the actual plugin is loaded. This is a rust binary that is loaded by the Security checker.
This is pretty much the same as the java loader but in rust. This is incase any java based security checks are bypassed, the rust loader acts as 
a backup.

In addition to the security checks, it also does a few more things like:
- verifying the security checker checksum, verifying the preloader checksum. (mutual verification)
- Runs Watchdogs to monitor the jvm & other processes.

Planning on using VMProtect & Themida for this however, we might have to look into other options since it seems like both of them are easily bypassed.
There are literally youtube tutorials on how to bypass them in a few minutes. But they still need the file on disk to reverse it. 

So perhaps we must look into In-Memory execution of the rust loader. (This starts getting into the realm of malware). So we need a rust loader for the rust loader? :Sob:

Also fuck windows support. Too many faggots can download a random debugger or analysis software or public scripts for reverse engineering. dropping windows support completely.

## Ideas & Security Issues Addressed or to be Addressed

- Randomize the data collection methods or the order of data being sent to the server.

- Brownie believes that jvm whitelisting is a useless idea because it can be easily bypassed by because the check could be easily removed.
however, he might have been thinking about clientside checks. We can just make the client send the jvm version to the server and let server
also verify it. This way, even if the client removes the check, the server will still verify it. 
(modifying the client will be detected by server & other components, they also have to do it successfully the first try)

- "To make it more secure you shouldn’t use a normal URLClassLoader and define a custom format which you send via an encrypted tcp connection. 
You can further enhance this by first checkt the TLS certificate of the server to prevent man in the middle attacks" - Micartey. Even though we use
ECDH for key exchange along with aes keys, we can still add this to make it more secure.

- Implementation of the session key is currently flawed.

- don't keep any security checks in preloader. maybe something like it starts, sends a request to server & loads
simplest security checks like license, hwid, checksum then sends to server (just classes not plugin). if successful, we load the real java
loader which does the rest of the checks & loads rust loader.

- make different versions of clientside & configurable backend in order to support general java applications & tap into a larger market.

### JVM Whitelisting 
A planned security feature in which the server will only accept connections from a specific JVM version. This is to prevent any custom JVMS
designed to bypass security or dump classes.

This is however, a pretty "heavy" security feature in the sense it can take a little bit of time to verify all of the components of the jvm.

Concern: is it even possible on most hosts to traverse the jvm directory? I'd assume they dont give access to it.\

Vish- Honestly if somehow you could verify SHA checksums for popular jvm's like azul, temurin etc etc, version feels too much
the way to approach this would be to allow people running in conventional hosts to do a checksum 
and for custom hosts provide them with jvm ourselves? can term as a performant fork

Athish- most practical solution is to have a database of checksums for popular JVMs like azul,temurin,corretto,semurin etc. and then
ask the client to use them or ask them to provide the specific build & version details of the JVM they are using and then if it is public,
we'll verify it for ourselves and add it to the database. Providing custom jvm is kinda pointless for just 1 plugin. its only worth it if
we wanna run encrypted bytecode and classes.

#### Benchmarks
On average it takes around 1 second to verify all the components of the JVM. Which in reality isn't that bad actually.

![img.png](assets/jvmw1.png)

but by assuming that only files in bin directory are modified, it will take only 200ms

![img.png](assets/jvmw2.png)

to minimize taken time and maximize security impact, it's better to check for lib & bin directories only

![img.png](assets/jvmw3.png)

**_rt.jar_** seems to be the to-go file to check, but I think it's better to check all the files.
Rt.jar is a file that contains the compiled class files for the Java Runtime environment's base. It also contains the bootstrap classes, which are the run-time classes that make up the Java platform's core API.

## Resources to look into
- [Hypr Security Encyclopedia](https://www.hypr.com/security-encyclopedia)
- ECDSA VS ECDH VS ECIES
- PGP
- In memory program execution
- Themida
- VMProtect
- [Zeroization](https://www.hypr.com/security-encyclopedia/zeroization)
- [WhiteBox Cryptography](https://www.hypr.com/security-encyclopedia/whitebox-encryption)
- https://www.theserverside.com/blog/Coffee-Talk-Java-News-Stories-and-Opinions/jvm-options-java-parameters-command-line-environment-variable-list-xms-xmx-memory
- https://www.jrebel.com/blog/jvm-options-cheat-sheet

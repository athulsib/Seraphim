# Seraphim v3.0 
Next Generation of Seraphim. The Aim of Seraphim is to be the one of the most secure anti-piracy systems in the Industry in this generation or next.

**Combined efforts of:**
- **Athish** _@ResonosStudios_
- **AkramLZ** _@MakeraGames_
- **Brownie** _@qTechnologies_
- **Micartey/Clientastisch** _@jCloak_

**DO NOT SHARE, HINT, OR TALK ABOUT ANY PART OF THIS DOCUMENTATION TO ANYONE. THIS IS STRICTLY CONFIDENTIAL.**\
I might even consider NDAs for this project in the future 💀
# Proposed Ideas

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

#### Checks:
**Pre:**
  - Verify Session key
  - Verify pre-loader checksum
  - HWID Check (check mismatch on server?)

**Post**
 - Anti Agent Checks (agentpath, agentlib, javaagent)
 - Anti Debugger & Remote Debugger Checks  (Xdebug,jdwp,Xrunjdwp,jdwp=,suspend)  [Learn more.](https://www.baeldung.com/java-application-remote-debugging)
 - vmDynLibs attach or instrument Check
 - Anti Histogram checks (PrintClassHistogram)
 - Anti Memory Dump Checks (dump, heapdump, hprof, jmap, jhat, jstack, jstat, jinfo, jmap, jps, jstat, jstatd, jvisualvm, jconsole, jmc tools)
 - Anti GC Analysis Checks (verbose:gc, PrintGC, PrintGCDetails, PrintGCTimeStamps, PrintGCDateStamps, PrintHeapAtGC, PrintTenuringDistribution, PrintReferenceGC,
PrintAdaptiveSizePolicy, PrintPromotionFailure, PrintFLSStatistics, PrintFLSCensus, PrintCMSStatistics, PrintCMSInitiationStatistics, PrintCMSAdaptiveSizePolicy)

**Working**: Once the checks are all done, it then connects to the server to get the rust loader.

### Rust Loader
The actual loader for the plugin. This is where the actual plugin is loaded. This is a rust binary that is loaded by the Security checker.
This is pretty much the same as the java loader but in rust. This is incase any java based security checks are bypassed, the rust loader acts as 
a backup.

In addition to the security checks, it also does a few more things like verifying the security checker checksum, verifying the preloader checksum.

Planning on using VMProtect & Themida for this.


## Security Issues Addressed or to be Addressed





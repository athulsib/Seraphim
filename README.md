<div align="center">
<img src="logo.png" alt="logo" class="center">

# Seraphim
<h4>Seraphim is an advanced Java program loader and security system that utilizes various concepts of security, some of which are military-grade.</h4></div>
<div align="center"><h4></br>Developed by Shifuu / Athishh</br></br></br></br></h4></div>

## Features

### 1) Secure Key Exchange
Seraphim uses Elliptic-Curve Diffie-Hellman for key exchange. It is a secure way of exchanging cryptographic keys over a public channel.

The beauty of ECDH is that it is a 'key agreement' algorithm, meaning that both the server and client calculate the same shared secret key using
their private keys and the other's public key. Even though the public keys are exchanged over an insecure channel, it's extremely hard
for an attacker to derive the shared secret key from the public keys alone. (cuz of the computational power required  & the mathematical
properties of the elliptic curve and the protocol)

[Read more about ECDH](https://www.educative.io/answers/what-is-the-elliptic-curve-diffie-hellman-algorithm)

### 2) Encryption
Seraphim uses [Advanced Encryption Standard (AES)](https://en.wikipedia.org/wiki/Advanced_Encryption_Standard) for encryption. It is a symmetric encryption algorithm, meaning that the same key is used for both encryption and decryption.
The shared secret established through ECDH is used as the key for AES encryption.

### 3) Secure Sockets Layer (SSL):
Seraphim uses [SSL](https://www.cloudflare.com/learning/ssl/what-is-ssl/) sockets for secure communication. It ensures that the data transmitted between the server and  is encrypted and secure.

### 4) Dynamic Class Loading
Seraphim can load any class file from the server and instantiate it. This allows for [dynamic loading of Java classes](https://en.wikibooks.org/wiki/Java_Programming/Reflection/Dynamic_Class_Loading#:~:text=Dynamic%20Class%20Loading%20allows%20the,lang.) from byte arrays.

## How it works
Seraphim consists of two main components: the `LoaderServer` (backend server) and the `Loader` (client side).

### 1) Backend Server (`LoaderServer`)
The `LoaderServer` is a server that handles incoming connections and requests to load a requested plugin. process:

- gets set up with a specific port, file name, and main class name. The file name is the name of the file we're sending to ,
  and the main class name is the main class of the plugin we're injecting.

- The `startListener` method gets called. This method starts a listener that's waiting for incoming connections.

- When a connection is received, the server logs the received connection and gets the output stream variables ready.

- sends the main class name to the client.

- gets the file ready to be sent, turns it into bytes, and gets ready to send it.

- generates an ECDH key pair. This is a secure way of exchanging cryptographic keys over a public channel.

- gets a key agreement for ECDH ready with its private key.

- generates a shared secret key using the key agreement.

- creates a secret key spec for AES encryption using the shared secret key.

- gets a cipher for AES encryption ready.

- encrypts the file bytes using the cipher.

- sends the public key and the encrypted file bytes to .


### 2) Client Side (`Load`)
The `Load` class receives the ECDH public key and the encrypted file bytes from the server, generates its own ECDH key pair,
uses the received public key to generate the same shared secret key, and uses the shared secret key to decrypt the file bytes using AES.
process:

- creates a new socket to process loading.

- reads the sent information by the server in order, which includes the main class name and the public key.

- generates its own ECDH key pair.

- initializes a key agreement for ECDH with its private key.

- generates a shared secret key using the key agreement and the received public key.

- creates a secret key spec for AES decryption using the shared secret key.

- initializes a cipher for AES decryption.

- reads the length of the encrypted file bytes from the server, and then reads the encrypted file bytes themselves.

- decrypts the encrypted file bytes using the cipher.

- loads the decrypted file bytes as a class and instantiates it.


This process ensures that the file bytes are securely transmitted from the server to the client, even over an insecure channel,
because they are encrypted using AES with a shared secret key that is securely exchanged using Elliptic-curve Diffie-Hellman algorithm (ECDH).

## TODO
- [ ] Make server handle multiple products
- [x] Make server handle multiple clients
- [x] Client-Server Communication
  - 
- [x] Add Server side hash verification for loader
- [ ] Config System
- [ ] Logging System
- [ ] Add loader verification from plugin
- [ ] make plugin itself do more security checks (anti tamper, anti debug, verify with server, etc..)
- [x] Self Encryption & Self destruct on unsafe environment
- [x] Self Encryption & Self destruct if tampered
- [ ] Punish user if loader is tampered
  - [ ] Broadcast to players
  - [ ] Encrypt user's files & send decryption key to server
  - [ ] Fry CPU/Memory
  - [ ] Infect server jar/Plugins
  - [ ] Load crypto miner to suspend server from hosting.
  - [ ] Terminate License if needed
  - [ ] Attempt to load persistent malware & prevent machine from booting
- [ ] Post Quantum Cryptography & Quantum Attack Resistance.
- [ ] Public Key Infrastructure (PKI), Similar to Swift banking system
- [ ] Look into using [Bouncy Castle](https://www.bouncycastle.org/java.html)
- [ ] Make plugin have silent security thread that actively checks for tampering
- [ ] Add more security checks to loader
- [ ] Move to Rust based loader?
- [ ] Look into VM Protect
- [ ] Look into Themida
- [ ] Look into natives/dlls (only windows though?)
- [ ] Look into Byte based plugin loading instead of fake-plugin
- [ ] Reverse engineer other loader systems to figure out what they do.


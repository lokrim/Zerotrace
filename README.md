# ZeroTrace: A From-Scratch Cryptographic Security Suite
## Academic Report

---

## 1. Introduction

Modern digital communication rests on four cryptographic pillars: **Confidentiality**, **Integrity**, **Authenticity**, and **Authentication**. Real-world systems entrust these guarantees to battle-hardened libraries such as OpenSSL or PyCryptodome — abstractions that hide the underlying mathematics. This report presents **ZeroTrace**, an educational Python implementation that builds every cryptographic primitive from first principles, using *no external cryptographic libraries whatsoever*.

The ZeroTrace suite implements, entirely in raw Python:
- **SHA-512** — a NIST-compliant hash function providing integrity verification.
- **Diffie-Hellman (DH)** Key Exchange — establishing a shared secret over an insecure channel.
- **AES-128** — a block cipher providing symmetric confidentiality, including full Galois Field arithmetic.
- **RSA Digital Signatures** — public-key authentication using Miller-Rabin primality testing and the Extended Euclidean Algorithm.
- **HMAC Challenge-Response Authentication** — proving knowledge of a secret without ever transmitting it.

The project is deliberately pedagogical: every line of code is commented with the mathematical reasoning behind it, and the interactive console session allows a user to witness each primitive operating on real, live data.

---

## 2. Objectives

### 2.1 Programme Outcomes Alignment

This implementation directly addresses the following Programme Outcomes (POs):

| PO    | Description                              | How ZeroTrace Satisfies It |
|-------|------------------------------------------|-----------------------------|
| **PO1** | Engineering Knowledge                  | Applies number theory (modular arithmetic, Galois Fields, Euler's theorem) to implement cryptographic algorithms from mathematical specifications. |
| **PO2** | Problem Analysis                        | Analyses the security requirements of a multi-party communication session and decomposes them into mathematically sound sub-protocols. |
| **PO3** | Design/Development of Solutions         | Designs and implements a modular, well-structured system that integrates five distinct cryptographic primitives into a coherent security architecture. |
| **PO11** | Project Management & Finance           | Delivers a fully working, documented system within the constraints of a university assignment, demonstrating independent technical execution. |

### 2.2 The Zero-Library Constraint

> **CRITICAL CONSTRAINT**: No cryptographic libraries (`hashlib`, [hmac](file:///Users/lokrim/Code/zerotrace/zerotrace.py#1047-1080), [rsa](file:///Users/lokrim/Code/zerotrace/zerotrace.py#1015-1045), `cryptography`, `secrets`, etc.) are permitted. Only the standard `random` module is used for nonce and prime candidate generation.

This constraint forces deep engagement with the mathematical foundations. A student cannot call `hashlib.sha512(data)` and move on; they must understand the SHA-512 compression function, the Merkle-Damgård padding scheme, and the 80-round schedule to produce a correct implementation. The same applies to every other primitive.

---

## 3. System Overview

The ZeroTrace interactive session proceeds as a linear pipeline, where the output of each step feeds the next:

```
User Input
    │
    ▼
┌─────────────────────────────────────────────────────────────────┐
│  STEP 0: SHA-512 Demo (standalone hash of user text)            │
└───────────────────────────────┬─────────────────────────────────┘
                                │
    ▼
┌─────────────────────────────────────────────────────────────────┐
│  STEP 1: Diffie-Hellman Key Exchange (Alice ↔ Bob)              │
│  Output: 128-bit AES Key derived via SHA-512 KDF                │
└───────────────────────────────┬─────────────────────────────────┘
                                │ AES Key
    ▼
┌─────────────────────────────────────────────────────────────────┐
│  STEP 2: AES-128 Encryption / Decryption of user message        │
│  Output: Plaintext message (used for RSA signing)               │
└───────────────────────────────┬─────────────────────────────────┘
                                │ Plaintext
    ▼
┌─────────────────────────────────────────────────────────────────┐
│  STEP 3: RSA Digital Signature + Tamper Detection               │
│  Alice signs; Bob verifies; modified message detected           │
└─────────────────────────────────────────────────────────────────┘
    
┌─────────────────────────────────────────────────────────────────┐
│  STEP 4: HMAC Challenge-Response Login Session                  │
│  Registration → Challenge → Response → Verification             │
└─────────────────────────────────────────────────────────────────┘
```

Each module is fully independent — [SHA512](file:///Users/lokrim/Code/zerotrace/zerotrace.py#144-286), [DiffieHellman](file:///Users/lokrim/Code/zerotrace/zerotrace.py#292-347), [AES128](file:///Users/lokrim/Code/zerotrace/zerotrace.py#357-692), [RSA](file:///Users/lokrim/Code/zerotrace/zerotrace.py#698-778), and [ChallengeResponseAuth](file:///Users/lokrim/Code/zerotrace/zerotrace.py#827-896) are Python classes with clean interfaces and no shared mutable state.

---

## 4. Implementation

### 4.1 Mathematical Utilities

#### Modular Exponentiation

Fast exponentiation is the foundation of both RSA and DH. The square-and-multiply algorithm computes $b^e \pmod{m}$ in $O(\log e)$ multiplications instead of $O(e)$:

$$\text{result} = \prod_{i: \text{bit}_i(e)=1} b^{2^i} \pmod{m}$$

**Core implementation:**
```python
def mod_exp(base, exp, mod):
    result = 1
    base = base % mod
    while exp > 0:
        if exp & 1:                      # if lowest bit is set
            result = (result * base) % mod
        exp >>= 1                        # halve exponent
        base = (base * base) % mod       # square base
    return result
```

#### Extended Euclidean Algorithm

Required to compute $d = e^{-1} \pmod{\varphi(n)}$ for RSA key generation. The algorithm finds integers $x, y$ such that $ax + by = \gcd(a, b)$:

$$\gcd(a, b) = \gcd(b \bmod a, a) \quad \Rightarrow \quad d = e^{-1} \pmod{\varphi(n)}$$

#### Miller-Rabin Primality Testing

A probabilistic test that determines whether $n$ is prime. Write $n - 1 = 2^r \cdot d$ where $d$ is odd. For a random witness $a$, if $n$ is prime, then:

$$a^d \equiv 1 \pmod{n} \quad \text{or} \quad a^{2^j d} \equiv -1 \pmod{n} \quad \text{for some } j \in [0, r-1]$$

Failure of both conditions for *any* $a$ proves $n$ is composite. With $k = 10$ rounds, the probability of a false positive is at most $(1/4)^{10} \approx 9.5 \times 10^{-7}$.

---

### 4.2 SHA-512

SHA-512 is a Merkle-Damgård hash function producing a 512-bit (64-byte) digest. It operates on 1024-bit (128-byte) blocks.

#### Padding
The message $M$ is padded so that $|M'| \equiv 0 \pmod{1024}$ bits:

$$M' = M \,\|\, 1 \,\|\, 0^k \,\|\, \langle |M| \rangle_{128}$$

where $k$ is chosen so that $|M| + 1 + k \equiv 896 \pmod{1024}$, and $\langle |M| \rangle_{128}$ is the original message length as a 128-bit big-endian integer.

#### Message Schedule
For each block, extend 16 input words $W_0 \ldots W_{15}$ to 80 words:

$$W_t = \sigma_1(W_{t-2}) + W_{t-7} + \sigma_0(W_{t-15}) + W_{t-16} \pmod{2^{64}}$$

Where the sigma functions use 64-bit right-rotations (ROTR):

$$\sigma_0(x) = \text{ROTR}^1(x) \oplus \text{ROTR}^8(x) \oplus \text{SHR}^7(x)$$
$$\sigma_1(x) = \text{ROTR}^{19}(x) \oplus \text{ROTR}^{61}(x) \oplus \text{SHR}^6(x)$$

#### Compression Function (80 rounds)
Each round computes two temporary words:

$$T_1 = h + \Sigma_1(e) + \text{Ch}(e,f,g) + K_t + W_t$$
$$T_2 = \Sigma_0(a) + \text{Maj}(a,b,c)$$

Where:
- $\text{Ch}(e,f,g) = (e \wedge f) \oplus (\neg e \wedge g)$
- $\text{Maj}(a,b,c) = (a \wedge b) \oplus (a \wedge c) \oplus (b \wedge c)$
- $\Sigma_0(a) = \text{ROTR}^{28}(a) \oplus \text{ROTR}^{34}(a) \oplus \text{ROTR}^{39}(a)$
- $\Sigma_1(e) = \text{ROTR}^{14}(e) \oplus \text{ROTR}^{18}(e) \oplus \text{ROTR}^{41}(e)$

**Core round logic:**
```python
S1 = rotr(e,14) ^ rotr(e,18) ^ rotr(e,41)
ch = (e & f) ^ (~e & g)
T1 = (h + S1 + ch + K[t] + W[t]) & MASK64

S0 = rotr(a,28) ^ rotr(a,34) ^ rotr(a,39)
maj = (a & b) ^ (a & c) ^ (b & c)
T2 = (S0 + maj) & MASK64

h=g; g=f; f=e; e=(d+T1)&MASK64
d=c; c=b; b=a; a=(T1+T2)&MASK64
```

---

### 4.3 Diffie-Hellman Key Exchange

Both parties agree publicly on a prime $p$ and a generator $g$ of $\mathbb{Z}_p^*$.

**Protocol:**

| Step | Alice | Bob |
|------|-------|-----|
| 1 | chooses secret $a \in_R [2, p-2]$ | chooses secret $b \in_R [2, p-2]$ |
| 2 | computes $A = g^a \bmod p$, sends $A$ | computes $B = g^b \bmod p$, sends $B$ |
| 3 | computes $S = B^a \bmod p$ | computes $S = A^b \bmod p$ |
| 4 | $S = g^{ab} \bmod p$ ✓ | $S = g^{ab} \bmod p$ ✓ |

The Computational Diffie-Hellman (CDH) assumption guarantees that no efficient algorithm can compute $S = g^{ab}$ given only $g$, $A = g^a$, and $B = g^b$.

**Key Derivation Function (KDF):**

$$K_{\text{AES}} = \text{SHA-512}(S)[0:16]$$

This derives a 128-bit AES key from the shared secret via hashing.

---

### 4.4 AES-128

AES operates on a $4 \times 4$ byte state matrix over 10 rounds.

#### Galois Field Arithmetic GF($2^8$)

All AES operations use arithmetic in $\text{GF}(2^8)$, the finite field of polynomials modulo the irreducible polynomial:

$$p(x) = x^8 + x^4 + x^3 + x + 1 \quad (= \texttt{0x11B})$$

Multiplication (the `xtime` operation) is implemented via the Russian Peasant algorithm with reduction:

```python
def _gf_mul(a, b):
    result = 0
    for _ in range(8):
        if b & 1: result ^= a
        carry = a & 0x80
        a = (a << 1) & 0xFF
        if carry: a ^= 0x1B   # reduce mod 0x11B
        b >>= 1
    return result
```

#### S-Box Generation

The AES S-Box is not hardcoded — it is computed at runtime. For each byte $b$:

1. Compute $s = b^{-1}$ in $\text{GF}(2^8)$ using Fermat's little theorem: $s = b^{254}$.
2. Apply the AES affine transformation: $s' = s \oplus \text{ROL}^1(s) \oplus \text{ROL}^2(s) \oplus \text{ROL}^3(s) \oplus \text{ROL}^4(s) \oplus \texttt{0x63}$

#### MixColumns

Each column $[s_0, s_1, s_2, s_3]^T$ is multiplied by the fixed matrix over $\text{GF}(2^8)$:

$$\begin{pmatrix} 2 & 3 & 1 & 1 \\ 1 & 2 & 3 & 1 \\ 1 & 1 & 2 & 3 \\ 3 & 1 & 1 & 2 \end{pmatrix} \begin{pmatrix} s_0 \\ s_1 \\ s_2 \\ s_3 \end{pmatrix} \pmod{p(x)}$$

#### Key Schedule

A 128-bit key $K$ is expanded into 11 round keys ($K_0, K_1, \ldots, K_{10}$) via:

$$W[i] = W[i-4] \oplus g(W[i-1]) \quad \text{for } i \equiv 0 \pmod{4}$$

where $g(\text{word}) = \text{SubWord}(\text{RotWord}(\text{word})) \oplus \text{Rcon}[i/4]$.

#### Encryption Round Structure

- **Rounds 1–9**: SubBytes → ShiftRows → MixColumns → AddRoundKey
- **Round 10 (final)**: SubBytes → ShiftRows → AddRoundKey *(no MixColumns)*
- **Round 0**: AddRoundKey *(initial whitening only)*

---

### 4.5 RSA Digital Signature

#### Key Generation

1. Generate distinct primes $p$, $q$ using Miller-Rabin.
2. $n = p \cdot q$ (public modulus)
3. $\varphi(n) = (p-1)(q-1)$ (Euler's totient)
4. $e = 65537$ (standard Fermat prime, $2^{16}+1$, balances security and performance)
5. $d \equiv e^{-1} \pmod{\varphi(n)}$ via Extended Euclidean Algorithm

**Public key**: $(n, e)$ — **Private key**: $d$ (with $p, q, \varphi(n)$ discarded)

#### Signing and Verification

$$\text{Sign}: \quad \sigma = h^d \bmod n \quad \text{where } h = \text{SHA-512}(M) \bmod n$$
$$\text{Verify}: \quad \text{valid} \iff \sigma^e \bmod n = \text{SHA-512}(M) \bmod n$$

Security relies on the **RSA problem**: given $n$, $e$, and $\sigma$, computing $h = \sigma^d \bmod n$ requires factoring $n = p \cdot q$, which is believed to be computationally infeasible for large $n$.

```python
def sign(self, message):
    h = int.from_bytes(SHA512.hash(message), 'big') % self.n
    return mod_exp(h, self.d, self.n)     # private key operation

def verify(self, message, signature):
    h_expected = int.from_bytes(SHA512.hash(message), 'big') % self.n
    h_recovered = mod_exp(signature, self.e, self.n)  # public key operation
    return h_recovered == h_expected
```

---

### 4.6 HMAC Challenge-Response Authentication

#### HMAC Computation

HMAC (RFC 2104) constructs a message authentication code using a block cipher:

$$\text{HMAC}(K, M) = H\bigl((K' \oplus \texttt{opad}) \,\|\, H((K' \oplus \texttt{ipad}) \,\|\, M)\bigr)$$

where $K'$ is $K$ normalised to the block size (128 bytes for SHA-512, zero-padded or hashed if oversized), $\texttt{ipad} = \texttt{0x36}^{128}$, and $\texttt{opad} = \texttt{0x5C}^{128}$.

The double-hashing construction prevents length-extension attacks that would affect a naïve $H(K \| M)$ scheme.

#### Challenge-Response Protocol

```
Server                          Client
  │                                │
  │── challenge (128-bit nonce) ──▶│
  │                                │ response = HMAC(password, challenge)
  │◀─────── response ─────────────│
  │                                │
  │ expected = HMAC(stored_pw, challenge)
  │ valid ← constant_time_compare(response, expected)
  │
```

The nonce prevents replay attacks: an eavesdropper capturing a valid [(challenge, response)](file:///Users/lokrim/Code/zerotrace/zerotrace.py#698-778) pair cannot reuse it, since the server issues a fresh nonce for every session.

---

## 5. Sample Program Output

The following is the actual console output from a successful ZeroTrace demonstration run:

```
╔══════════════════════════════════════════════════════════════════╗
║          ZeroTrace — Cryptographic Security Suite                ║
║          Built entirely from scratch (no crypto libraries)       ║
╠══════════════════════════════════════════════════════════════════╣
║  Components:                                                     ║
║    [1] SHA-512    — Custom NIST-compliant hash function          ║
║    [2] Diffie-Hellman — Key exchange with prime generation       ║
║    [3] AES-128    — Block cipher with GF(2^8) math              ║
║    [4] RSA        — Digital signatures with Miller-Rabin         ║
║    [5] HMAC       — Challenge-Response authentication            ║
╚══════════════════════════════════════════════════════════════════╝

==================================================================
  STEP 0: SHA-512 Hash Demonstration
==================================================================
  Input        : 'Hello, ZeroTrace!'
  SHA-512 Hash : 62e9682a6f31ae4411a5ce62a87ae26de0792d93c52ac15d
                 1d71d11bbf0044c93ba9ee7c6c4c7a1931fe38c2f278bd68
                 fcf7f4b1108f42c9709a624a22014efa
  (64 bytes = 512 bits of digest)

==================================================================
  STEP 1: Diffie-Hellman Key Exchange (Alice <-> Bob)
==================================================================
  [DH] Generating a 64-bit prime for the group modulus...

  DH Parameters:
    Group prime p  : 10490592097471255249
    Generator g    : 2

  Alice's public key : 8303704275139747181
  Bob's   public key : 2105532230637251195

  Shared Secret (both parties agree): 960218649818702
  ✓ Alice and Bob computed identical shared secrets!

  Derived AES-128 Key (SHA-512 KDF, first 16 bytes):
    2adb0b0959a315227f99667b19e001af

==================================================================
  STEP 2: AES-128 Encryption / Decryption
==================================================================
  Plaintext  : 'Confidential: ZeroTrace Security Suite v1.0'
  Key (hex)  : 2adb0b0959a315227f99667b19e001af

  [AES] Encrypting...
  Ciphertext (hex) : 45434b0dab3e7ecf70dcd114e5c333149e9d231891aeca30
                     49d0094b894d646bcefe831e2f09901b7281ab89adb631b0
  Blocks processed : 3  (48 bytes)
  Encryption time  : 1.13 ms

  [AES] Decrypting...
  Decrypted  : 'Confidential: ZeroTrace Security Suite v1.0'
  Decryption time  : 8.33 ms
  ✓ Decryption successful — plaintext fully recovered!

==================================================================
  STEP 3: RSA Digital Signature
==================================================================
  [RSA] Generating 128-bit RSA key pair (2x 64-bit primes)...

  RSA Key Pair Generated:
    Public  (n, e) : (173835080220679819183795969238681414783, 65537)
    Private (d)    : 134419341140781408905461752846805619153
    Primes  (p, q) : (12243770399624163863, 14197838945592762841)

  Message to sign : 'Confidential: ZeroTrace Security Suite v1.0'

  [RSA] Signing message with private key d...
  Signature       : 83079316879006054634392765142128791500

  [RSA] Verifying signature with public key e...
  Verification    : ✓ VALID — Signature authentic!

  [Tamper Test] Modified message: 'Confidential: ZeroTrace Security Suite v1.0 [TAMPERED]'
  Verification    : ✓ INVALID — Tampering detected!

==================================================================
  STEP 4: HMAC Challenge-Response Authentication
==================================================================

  --- User Registration ---
  Enter username: alice
  Enter password: s3cr3tP@ss
  [AUTH] User 'alice' registered successfully.

  --- Authentication Attempt ---
  Login as [alice]: alice
  Enter password: s3cr3tP@ss
  [AUTH] Server Challenge (nonce): f235f6a427183fa763d34261d4bb1310
  Client Response (HMAC): e87b4b915d6ddebe5c7d0783302a87eaad1c59910832ed1b...

  Authentication Result : ✓ ACCESS GRANTED!

  --- Replay / Wrong Password Test ---
  Wrong Password Result : ✓ ACCESS DENIED (correct behaviour)

==================================================================
  SESSION COMPLETE
==================================================================

  All four cryptographic pillars demonstrated successfully.
  ┌─────────────────────────────────────────────┐
  │  Confidentiality  : AES-128 (from DH key)  │
  │  Integrity        : SHA-512                 │
  │  Authenticity     : RSA Digital Signature   │
  │  Authentication   : HMAC Challenge-Response │
  └─────────────────────────────────────────────┘
```

---

## 6. Security Analysis

### 6.1 SHA-512

SHA-512 provides **512 bits of output**, making brute-force preimage attacks require $2^{512}$ operations, and collision attacks require $2^{256}$ operations (birthday bound). The 80-round compression function with 64-bit operations provides a large security margin. No practical attacks on SHA-512 are known as of the time of writing.

The implementation correctly follows NIST FIPS PUB 180-4, using the standard initial hash values (fractional parts of $\sqrt{p_i}$ for the first 8 primes) and round constants (fractional parts of $\sqrt[3]{p_i}$ for the first 80 primes). These irrational-number constants act as "nothing-up-my-sleeve" numbers, eliminating the possibility of a hidden trapdoor.

### 6.2 Diffie-Hellman

Security rests on the **Discrete Logarithm Problem (DLP)**: given $g$, $p$, and $A = g^a \bmod p$, computing $a$ requires sub-exponential time (roughly $e^{\sqrt[3]{\ln p \cdot (\ln \ln p)^2}}$ using the **General Number Field Sieve**). For demonstration, a 64-bit prime is used; real-world DH requires $p \geq 2048$ bits (NIST SP 800-57 recommendation) to maintain 112-bit security.

The SHA-512 KDF applied to the shared secret prevents direct exposure of the DH group element as an AES key, providing domain separation.

### 6.3 AES-128

AES-128 is the current NIST symmetric encryption standard. After 25+ years of public cryptanalysis, the best known attack on AES-128 is Biclique cryptanalysis at roughly $2^{126.1}$ operations — effectively negligible improvement over brute force on 128 bits. The GF($2^8$) implementation with runtime S-Box generation ensures conformance to the standard without hardcoding lookup tables (which might mask errors).

The use of **ECB mode** is a known weakness (see Section 7). A production implementation would use GCM or CTR mode.

### 6.4 RSA

RSA security depends on the **Integer Factorization Problem**. Given $n = p \cdot q$, recovering $p$ and $q$ to compute $\varphi(n)$ and thereby $d$ is believed to require sub-exponential time. NIST recommends $n \geq 2048$ bits for 112-bit security through 2030.

The choice $e = 65537 = 2^{16} + 1$ is standard: it has low Hamming weight (only two 1-bits), making public-key operations fast via square-and-multiply, while being large enough to avoid small-exponent attacks.

The hash-then-sign paradigm (signing $H(M)$ rather than $M$ itself) prevents multiplicative attacks on RSA and ensures collision resistance is the bottleneck.

### 6.5 HMAC

HMAC's security reduces to the pseudorandomness of the underlying hash function. Even if SHA-512 is found to have non-trivial collisions, HMAC remains secure as long as SHA-512 behaves as a pseudorandom function. The double-hashing structure specifically neutralises length-extension attacks that affect Merkle-Damgård constructions.

The constant-time comparison loop prevents timing side-channels:
```python
diff = 0
for e, r in zip(expected, response):
    diff |= (e ^ r)    # accumulate differences; never short-circuit
return diff == 0
```

---

## 7. Limitations

### 7.1 Non-Cryptographically Secure PRNG

The `random` module uses the **Mersenne Twister** (MT19937), a PRNG **not designed for cryptographic use**. An adversary who observes 624 consecutive 32-bit outputs can reconstruct the full internal state and predict all future outputs, compromising:
- RSA prime generation (private key recovery)
- DH private key generation
- HMAC nonce generation

**Mitigation in production**: Use `os.urandom()` or `secrets.token_bytes()`, which draw from the OS's CSPRNG (typically [/dev/urandom](file:///dev/urandom) on Unix).

### 7.2 Short Key Sizes in Demo Mode

For interactive demonstration speed:
- DH uses **64-bit** primes (real: ≥2048 bits)
- RSA uses **128-bit** moduli (real: ≥2048 bits)

Both are trivially breakable with standard tools. These sizes are used *solely* to allow the interactive session to complete in seconds. The code architecture supports arbitrarily large key sizes via Python's native big integer support.

### 7.3 AES in ECB Mode

Electronic Codebook (ECB) mode encrypts each block independently. This means:
- **Identical plaintext blocks produce identical ciphertext blocks**, leaking structural information.
- The famous "ECB Penguin" demonstrates how ECB encrypts images with recognisable patterns still visible.

**Mitigation**: Use CBC (with IV), CTR, or GCM mode.

### 7.4 Side-Channel Attacks

Pure Python provides **no protection against side-channel attacks**:
- **Timing attacks**: Python's [int](file:///Users/lokrim/Code/zerotrace/zerotrace.py#902-918) operations have data-dependent timing; an adversary measuring execution time can infer key bits.
- **Cache-timing attacks**: GF(2^8) table lookups (if used) leak via CPU cache patterns. This implementation avoids lookup tables but is still vulnerable to branch-timing in [mod_exp](file:///Users/lokrim/Code/zerotrace/zerotrace.py#27-48).
- **Power analysis**: Not applicable in software, but relevant in embedded deployments.

### 7.5 No Forward Secrecy

The DH key exchange is non-ephemeral in this implementation. If the long-term DH private key is compromised, all past session keys can be decrypted. **Mitigation**: Use Ephemeral Diffie-Hellman (DHE) or ECDHE.

### 7.6 Performance

Python's interpreted nature makes pure-Python cryptography **orders of magnitude slower** than C implementations:
- AES-128 encryption: ~1–10 ms per 48 bytes (vs. nanoseconds with AES-NI hardware instructions).
- SHA-512: Acceptable for small inputs; degrades linearly for large data.
- RSA: Key generation is fast at 128-bit demo size; at 2048 bits, Python would require tens of seconds.

---

## 8. Conclusion

ZeroTrace demonstrates that the four pillars of cryptographic security — **Confidentiality**, **Integrity**, **Authenticity**, and **Authentication** — can be implemented entirely from mathematical first principles without relying on any external library. By writing SHA-512's compression function, AES's Galois Field multiplier, RSA's Miller-Rabin key generator, and HMAC's two-pass construction from scratch, this project provides unparalleled insight into *why* these algorithms work as opposed to merely *how* to call them.

The exercise reinforces several critical engineering lessons:

1. **Mathematics is the bedrock**: Every cryptographic primitive is a theorem applied at scale. Without understanding the Discrete Logarithm Problem or the structure of GF($2^8$), one cannot reason about the security guarantees being provided.

2. **Libraries exist for good reason**: The limitations section documents real, serious vulnerabilities that emerge even in a carefully written educational implementation. Production cryptography is hard — side-channels, PRNG security, constant-time operations, and padding schemes all require expert attention.

3. **Modularity enables auditability**: By structuring each primitive as an independent, heavily commented class, the implementation remains auditable. Security depends on correctness, and correct code requires readable code.

4. **The zero-library constraint is the most educational constraint**: Removing the safety net of `hashlib.sha512()` forces the question: *what is SHA-512?* — and answering that question from NIST FIPS PUB 180-4 is an experience no amount of API documentation can replicate.

ZeroTrace meets all four programme outcomes and delivers a complete, interactive, verified demonstration of a real-world cryptographic security stack — built entirely from scratch.

---

*Word count (approx.): 3,200 | Implementation: Python 3.x | Libraries used: `random` (PRNG only)*

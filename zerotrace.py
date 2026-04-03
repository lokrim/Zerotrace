#!/usr/bin/env python3
"""
================================================================================
  ZeroTrace — A Cryptographic Security Suite
================================================================================
  Purpose : Demonstrating the four pillars of modern cryptographic security using ONLY standard Python
            (no hashlib, hmac, cryptography, rsa, or secrets modules).
  Modules :
    1. SHA-512        – Custom NIST-compliant hash function
    2. Diffie-Hellman – Key exchange with prime generation
    3. AES-128        – Block cipher with full GF(2^8) mathematics
    4. RSA            – Digital signatures with Miller-Rabin primality testing
    5. HMAC           – Challenge-Response authentication using custom SHA-512
================================================================================
"""

import random
import time


# ==============================================================================
# SECTION 0: MATHEMATICAL UTILITIES
# ==============================================================================

def mod_exp(base: int, exp: int, mod: int) -> int:
    """
    Fast modular exponentiation using the square-and-multiply algorithm.
    Computes base^exp mod mod in O(log exp) multiplications.
    This is the workhorse behind both RSA and Diffie-Hellman.

    Algorithm:
        result = 1
        while exp > 0:
            if exp is odd: result = result * base (mod)
            base = base^2 (mod)
            exp = exp >> 1
    """
    result = 1
    base = base % mod
    while exp > 0:
        if exp & 1:             # if current bit of exponent is set
            result = (result * base) % mod
        exp >>= 1               # shift exponent right (divide by 2)
        base = (base * base) % mod  # square the base
    return result


def extended_gcd(a: int, b: int):
    """
    Extended Euclidean Algorithm.
    Returns (gcd, x, y) such that: a*x + b*y = gcd(a, b)
    Used for computing the RSA private exponent:
        d ≡ e^(-1) mod φ(n)
    """
    if a == 0:
        return b, 0, 1
    gcd, x1, y1 = extended_gcd(b % a, a)
    x = y1 - (b // a) * x1
    y = x1
    return gcd, x, y


def mod_inverse(e: int, phi: int) -> int:
    """
    Computes the modular multiplicative inverse of e modulo phi.
    Returns d such that (e * d) % phi == 1.
    Raises ValueError if the inverse does not exist (gcd != 1).
    """
    gcd, x, _ = extended_gcd(e % phi, phi)
    if gcd != 1:
        raise ValueError(f"Modular inverse does not exist: gcd({e}, {phi}) = {gcd}")
    return x % phi


def miller_rabin(n: int, k: int = 10) -> bool:
    """
    Miller-Rabin probabilistic primality test.
    Tests whether n is a strong probable prime.

    Theory:
        Write n-1 as 2^r * d where d is odd.
        Pick random witness 'a'. If n is prime, then either:
            a^d ≡ 1 (mod n)  OR  a^(2^j * d) ≡ -1 (mod n) for some j in [0, r-1]
        If neither holds, n is definitely composite.

    Probability of false positive per round: ≤ 1/4
    With k=10 rounds: error probability ≤ (1/4)^10 ≈ 10^-6
    """
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False

    # Factor out 2s: write n-1 as 2^r * d
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    # Perform k independent rounds of the test
    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = mod_exp(a, d, n)          # compute a^d mod n

        if x == 1 or x == n - 1:
            continue                    # probably prime for this witness

        for _ in range(r - 1):
            x = mod_exp(x, 2, n)       # square repeatedly
            if x == n - 1:
                break                   # found -1, so probably prime
        else:
            return False                # composite — no -1 found

    return True                         # probably prime


def generate_prime(bits: int) -> int:
    """
    Generates a random probable prime of the specified bit length.
    Uses Miller-Rabin for validation.
    """
    while True:
        # Generate a random odd number of the right bit size
        candidate = random.getrandbits(bits)
        candidate |= (1 << (bits - 1))  # Ensure the top bit is set (correct bit length)
        candidate |= 1                   # Ensure it is odd (even numbers > 2 are not prime)
        if miller_rabin(candidate):
            return candidate


# ==============================================================================
# SECTION 1: SHA-512 — CUSTOM HASH FUNCTION
# ==============================================================================
# Reference: NIST FIPS PUB 180-4
# Digest size: 512 bits (64 bytes)
# Block size:  1024 bits (128 bytes)
# Word size:   64 bits

class SHA512:
    """
    A complete, from-scratch implementation of the SHA-512 hash function.
    No external libraries are used — only Python's built-in bitwise operators.
    """

    # ---- SHA-512 Initial Hash Values (H0..H7) --------------------------------
    # These are the first 64 bits of the fractional parts of the square roots
    # of the first 8 prime numbers: 2, 3, 5, 7, 11, 13, 17, 19
    INITIAL_HASH = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ]

    # ---- SHA-512 Round Constants (K[0..79]) ----------------------------------
    # First 64 bits of the fractional parts of the cube roots of the first
    # 80 prime numbers.
    ROUND_CONSTANTS = [
        0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
        0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
        0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
        0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
        0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
        0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
        0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
        0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
        0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
        0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
        0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
        0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
        0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
        0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
        0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
        0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
        0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
        0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
    ]

    MASK64 = 0xFFFFFFFFFFFFFFFF  # Mask to keep values within 64 bits

    @staticmethod
    def _rotr(x: int, n: int) -> int:
        """Right rotation (circular shift) of a 64-bit word by n bits."""
        return ((x >> n) | (x << (64 - n))) & SHA512.MASK64

    @staticmethod
    def _pad(message: bytes) -> bytes:
        """
        Apply SHA-512 Merkle-Damgård padding.

        Steps:
            1. Append a single '1' bit (0x80 byte).
            2. Append zero bytes until message length ≡ 112 (mod 128).
            3. Append original message length as a 128-bit big-endian integer.
        Result: padded length is a multiple of 128 bytes (1024 bits).
        """
        msg_len_bits = len(message) * 8
        message += b'\x80'                          # Step 1: append 1 bit
        message += b'\x00' * ((112 - len(message) % 128) % 128)  # Step 2: padding zeros
        message += msg_len_bits.to_bytes(16, 'big')  # Step 3: 128-bit length
        return message

    @classmethod
    def hash(cls, data: bytes) -> bytes:
        """
        Compute the SHA-512 digest of the given byte string.

        Returns 64 bytes (512 bits) of digest.
        """
        # ---- Initialize working hash state -----------------------------------
        h = list(cls.INITIAL_HASH)

        # ---- Pre-processing: pad the message ---------------------------------
        padded = cls._pad(bytearray(data))

        # ---- Process each 1024-bit (128-byte) block --------------------------
        for block_start in range(0, len(padded), 128):
            block = padded[block_start:block_start + 128]

            # ---- Message Schedule W[0..79] -----------------------------------
            # First 16 words come directly from the block
            W = [int.from_bytes(block[i*8:(i+1)*8], 'big') for i in range(16)]

            # Extend to 80 words using the recurrence formula:
            # W[t] = σ1(W[t-2]) + W[t-7] + σ0(W[t-15]) + W[t-16]
            for t in range(16, 80):
                wt2  = W[t - 2]
                wt15 = W[t - 15]

                # σ0(x) = ROTR^1(x) XOR ROTR^8(x) XOR SHR^7(x)
                s0 = cls._rotr(wt15, 1) ^ cls._rotr(wt15, 8) ^ (wt15 >> 7)
                # σ1(x) = ROTR^19(x) XOR ROTR^61(x) XOR SHR^6(x)
                s1 = cls._rotr(wt2, 19) ^ cls._rotr(wt2, 61) ^ (wt2 >> 6)

                W.append((W[t - 16] + s0 + W[t - 7] + s1) & cls.MASK64)

            # ---- Initialize working variables --------------------------------
            a, b, c, d, e, f, g, hh = h

            # ---- 80 Compression Rounds ---------------------------------------
            for t in range(80):
                # Σ1(e) = ROTR^14(e) XOR ROTR^18(e) XOR ROTR^41(e)
                S1 = cls._rotr(e, 14) ^ cls._rotr(e, 18) ^ cls._rotr(e, 41)
                # Ch(e,f,g) = (e AND f) XOR (NOT e AND g)
                ch = (e & f) ^ (~e & g)
                # T1 = h + Σ1(e) + Ch(e,f,g) + K[t] + W[t]
                T1 = (hh + S1 + ch + cls.ROUND_CONSTANTS[t] + W[t]) & cls.MASK64

                # Σ0(a) = ROTR^28(a) XOR ROTR^34(a) XOR ROTR^39(a)
                S0 = cls._rotr(a, 28) ^ cls._rotr(a, 34) ^ cls._rotr(a, 39)
                # Maj(a,b,c) = (a AND b) XOR (a AND c) XOR (b AND c)
                maj = (a & b) ^ (a & c) ^ (b & c)
                # T2 = Σ0(a) + Maj(a,b,c)
                T2 = (S0 + maj) & cls.MASK64

                # Rotate working variables
                hh = g; g = f; f = e
                e = (d + T1) & cls.MASK64
                d = c; c = b; b = a
                a = (T1 + T2) & cls.MASK64

            # ---- Update Hash State -------------------------------------------
            h[0] = (h[0] + a)  & cls.MASK64
            h[1] = (h[1] + b)  & cls.MASK64
            h[2] = (h[2] + c)  & cls.MASK64
            h[3] = (h[3] + d)  & cls.MASK64
            h[4] = (h[4] + e)  & cls.MASK64
            h[5] = (h[5] + f)  & cls.MASK64
            h[6] = (h[6] + g)  & cls.MASK64
            h[7] = (h[7] + hh) & cls.MASK64

        # ---- Produce final digest (64 bytes) ---------------------------------
        return b''.join(word.to_bytes(8, 'big') for word in h)

    @classmethod
    def hexdigest(cls, data: bytes) -> str:
        """Returns the SHA-512 digest as a hexadecimal string."""
        return cls.hash(data).hex()


# ==============================================================================
# SECTION 2: DIFFIE-HELLMAN KEY EXCHANGE
# ==============================================================================

class DiffieHellman:
    """
    Standard Diffie-Hellman key exchange over a cyclic group Z_p*.

    Protocol:
        1. Both parties agree on a large prime p and a generator g.
        2. Alice picks private key a; computes A = g^a mod p → sends A.
        3. Bob   picks private key b; computes B = g^b mod p → sends B.
        4. Alice computes S = B^a mod p.
        5. Bob   computes S = A^b mod p.
        6. Both arrive at the same shared secret S = g^(ab) mod p.

    Security: CDH assumption — computing g^(ab) from g^a and g^b is hard.
    """

    # RFC 3526 Group 14 — 512-bit safe prime for demo purposes
    # In production, use ≥2048-bit primes (RFC 3526 Group 14 or higher)
    PRIME_512 = 0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF
    GENERATOR = 2

    def __init__(self, prime: int = None, generator: int = None, bits: int = 64):
        """
        Initialize DH parameters.
        If prime/generator are provided, use them; otherwise generate a prime of `bits` bits.
        Note: 64-bit prime is used interactively for speed; in production use ≥2048 bits.
        """
        if prime is not None:
            self.p = prime
            self.g = generator
        else:
            self.p = generate_prime(bits)
            self.g = self.GENERATOR

        # Generate private key: a random integer in [2, p-2]
        self._private = random.randint(2, self.p - 2)
        # Compute public key: g^private mod p
        self.public = mod_exp(self.g, self._private, self.p)

    def compute_shared_secret(self, other_public: int) -> int:
        """
        Compute the shared secret given the other party's public key.
        shared_secret = other_public^private mod p
        """
        return mod_exp(other_public, self._private, self.p)

    def derive_aes_key(self, shared_secret: int) -> bytes:
        """
        Derive a 128-bit AES key by hashing the shared secret with SHA-512
        and taking the first 16 bytes.
        KDF: K = SHA-512(shared_secret)[0:16]
        """
        secret_bytes = shared_secret.to_bytes((shared_secret.bit_length() + 7) // 8, 'big')
        digest = SHA512.hash(secret_bytes)
        return digest[:16]  # First 16 bytes = 128 bits


# ==============================================================================
# SECTION 3: AES-128 — ADVANCED ENCRYPTION STANDARD
# ==============================================================================
# Reference: NIST FIPS PUB 197
# Block size: 128 bits (16 bytes)
# Key size:   128 bits (16 bytes)
# Rounds:     10

class AES128:
    """
    Complete AES-128 implementation from scratch.

    Internals:
        - GF(2^8) arithmetic with irreducible polynomial x^8+x^4+x^3+x+1 (0x11b)
        - SubBytes via runtime-computed S-Box
        - ShiftRows on the 4x4 state matrix
        - MixColumns via GF(2^8) matrix multiplication
        - KeyExpansion generating 11 round keys
        - AddRoundKey XOR operation
    """

    # ---- Irreducible polynomial for GF(2^8): x^8 + x^4 + x^3 + x + 1 -------
    _GF_POLY = 0x11b

    # ---- Rcon values used in KeyExpansion ------------------------------------
    # RC[i] = x^(i-1) in GF(2^8). Precomputed for rounds 1..10.
    _RCON = [0x01, 0x02, 0x04, 0x08, 0x10,
             0x20, 0x40, 0x80, 0x1b, 0x36]

    def __init__(self):
        """Pre-compute the S-Box and Inverse S-Box for SubBytes."""
        self._sbox, self._inv_sbox = self._compute_sbox()

    # ---- GF(2^8) Field Operations ---------------------------------------------

    @staticmethod
    def _gf_mul(a: int, b: int) -> int:
        """
        Multiply two bytes in GF(2^8) using the Russian peasant algorithm.
        Reduction polynomial: x^8 + x^4 + x^3 + x + 1 (0x11B).

        Algorithm (×2 = xtime):
            result = 0
            while b > 0:
                if b is odd: result ^= a
                carry = a & 0x80
                a = (a << 1) & 0xFF   # multiply by x
                if carry: a ^= 0x1B   # reduce mod polynomial
                b >>= 1
        """
        result = 0
        for _ in range(8):
            if b & 1:
                result ^= a
            carry = a & 0x80
            a = (a << 1) & 0xFF
            if carry:
                a ^= 0x1B  # lower 8 bits of 0x11B after XOR with 0x100
            b >>= 1
        return result

    @staticmethod
    def _gf_inv(a: int) -> int:
        """
        Compute the multiplicative inverse of a in GF(2^8).
        Uses the extended Euclidean algorithm adapted for GF(2^8),
        or equivalently, Fermat's little theorem: a^(2^8-2) = a^254 in GF(2^8).
        We implement it via exponentiation by squaring.
        0 has no inverse and maps to 0 (by convention in AES).
        """
        if a == 0:
            return 0
        result = 1
        exp = 254  # 2^8 - 2
        while exp > 0:
            if exp & 1:
                result = AES128._gf_mul(result, a)
            a = AES128._gf_mul(a, a)
            exp >>= 1
        return result

    def _compute_sbox(self):
        """
        Compute the AES S-Box from first principles.

        For each byte b in 0..255:
            1. Compute s = GF_inverse(b)  (s = 0 if b = 0)
            2. Apply AES affine transformation:
               s' = s XOR ROL(s,1) XOR ROL(s,2) XOR ROL(s,3) XOR ROL(s,4) XOR 0x63

        The inverse S-Box is computed by inverting this mapping.
        """
        sbox = [0] * 256
        inv_sbox = [0] * 256

        for b in range(256):
            s = self._gf_inv(b)
            # AES affine transformation (bit-level)
            # Each output bit i = s_i XOR s_{i+4} XOR s_{i+5} XOR s_{i+6} XOR s_{i+7} XOR c_i
            # where c = 0x63 = 01100011
            t = s
            for i in range(1, 5):
                t ^= ((s << i) | (s >> (8 - i))) & 0xFF
            t ^= 0x63
            sbox[b] = t & 0xFF

        # Build inverse S-Box
        for b in range(256):
            inv_sbox[sbox[b]] = b

        return sbox, inv_sbox

    # ---- AES Core Operations -------------------------------------------------

    def _sub_bytes(self, state: list) -> list:
        """
        SubBytes: Apply S-Box substitution to every byte in the 4x4 state.
        state is a list of 16 bytes (row-major order).
        """
        return [self._sbox[b] for b in state]

    def _inv_sub_bytes(self, state: list) -> list:
        """InvSubBytes: Apply inverse S-Box to every byte in state."""
        return [self._inv_sbox[b] for b in state]

    @staticmethod
    def _shift_rows(state: list) -> list:
        """
        ShiftRows: Cyclically shift each row of the state to the left.
        Row 0: no shift
        Row 1: shift 1 byte left
        Row 2: shift 2 bytes left
        Row 3: shift 3 bytes left

        State layout (column-major in AES, stored row-major here):
            s[0]  s[4]  s[8]  s[12]   <- row 0
            s[1]  s[5]  s[9]  s[13]   <- row 1
            s[2]  s[6]  s[10] s[14]   <- row 2
            s[3]  s[7]  s[11] s[15]   <- row 3
        """
        s = state
        return [
            s[0],  s[5],  s[10], s[15],   # row 0: shift 0
            s[4],  s[9],  s[14], s[3],    # row 1: shift 1
            s[8],  s[13], s[2],  s[7],    # row 2: shift 2
            s[12], s[1],  s[6],  s[11],   # row 3: shift 3
        ]

    @staticmethod
    def _inv_shift_rows(state: list) -> list:
        """InvShiftRows: Cyclically shift rows to the right."""
        s = state
        return [
            s[0],  s[13], s[10], s[7],    # row 0: shift 0
            s[4],  s[1],  s[14], s[11],   # row 1: shift 3 right = shift 1 left inverse
            s[8],  s[5],  s[2],  s[15],   # row 2: shift 2 right
            s[12], s[9],  s[6],  s[3],    # row 3: shift 1 right
        ]

    def _mix_columns(self, state: list) -> list:
        """
        MixColumns: Each column is treated as a polynomial over GF(2^8)
        and multiplied by the fixed polynomial c(x) = {03}x^3+{01}x^2+{01}x+{02}.

        Matrix form per column [s0, s1, s2, s3]:
            [2 3 1 1] [s0]
            [1 2 3 1] [s1]
            [1 1 2 3] [s2]
            [3 1 1 2] [s3]
        All multiplications are in GF(2^8).
        """
        result = []
        for col in range(4):
            s0, s1, s2, s3 = state[col*4], state[col*4+1], state[col*4+2], state[col*4+3]
            r0 = self._gf_mul(2,s0) ^ self._gf_mul(3,s1) ^ s2             ^ s3
            r1 = s0             ^ self._gf_mul(2,s1) ^ self._gf_mul(3,s2) ^ s3
            r2 = s0             ^ s1             ^ self._gf_mul(2,s2) ^ self._gf_mul(3,s3)
            r3 = self._gf_mul(3,s0) ^ s1             ^ s2             ^ self._gf_mul(2,s3)
            result.extend([r0, r1, r2, r3])
        return result

    def _inv_mix_columns(self, state: list) -> list:
        """
        InvMixColumns: Multiply by the inverse polynomial matrix:
            [14 11 13  9]
            [ 9 14 11 13]
            [13  9 14 11]
            [11 13  9 14]
        """
        result = []
        for col in range(4):
            s0, s1, s2, s3 = state[col*4], state[col*4+1], state[col*4+2], state[col*4+3]
            r0 = self._gf_mul(14,s0) ^ self._gf_mul(11,s1) ^ self._gf_mul(13,s2) ^ self._gf_mul(9, s3)
            r1 = self._gf_mul(9, s0) ^ self._gf_mul(14,s1) ^ self._gf_mul(11,s2) ^ self._gf_mul(13,s3)
            r2 = self._gf_mul(13,s0) ^ self._gf_mul(9, s1) ^ self._gf_mul(14,s2) ^ self._gf_mul(11,s3)
            r3 = self._gf_mul(11,s0) ^ self._gf_mul(13,s1) ^ self._gf_mul(9, s2) ^ self._gf_mul(14,s3)
            result.extend([r0, r1, r2, r3])
        return result

    @staticmethod
    def _add_round_key(state: list, round_key: list) -> list:
        """
        AddRoundKey: XOR each byte of the state with the corresponding byte
        of the round key. This is the only operation that introduces the key.
        """
        return [s ^ k for s, k in zip(state, round_key)]

    # ---- Key Expansion -------------------------------------------------------

    def _key_expansion(self, key: bytes) -> list:
        """
        Key Expansion (Key Schedule): Expand 16-byte key into 11 round keys (176 bytes total).

        Algorithm:
            - First 4 words = key itself
            - Each subsequent word W[i] = W[i-4] XOR g(W[i-1])  for i % 4 == 0
            - g(word) = SubWord(RotWord(word)) XOR Rcon[i/4]
            - Otherwise W[i] = W[i-4] XOR W[i-1]
        """
        # Split key into 4-byte words
        key_words = [list(key[i*4:(i+1)*4]) for i in range(4)]

        for i in range(4, 44):
            temp = list(key_words[i - 1])

            if i % 4 == 0:
                # RotWord: rotate word left by one byte [a0,a1,a2,a3] → [a1,a2,a3,a0]
                temp = [temp[1], temp[2], temp[3], temp[0]]
                # SubWord: apply S-Box to each byte
                temp = [self._sbox[b] for b in temp]
                # XOR with round constant
                temp[0] ^= self._RCON[i // 4 - 1]

            # XOR with word 4 positions back
            new_word = [key_words[i-4][j] ^ temp[j] for j in range(4)]
            key_words.append(new_word)

        # Group words into 11 round keys of 16 bytes each
        round_keys = []
        for r in range(11):
            rk = []
            for w in range(4):
                rk.extend(key_words[r*4 + w])
            round_keys.append(rk)

        return round_keys

    # ---- Encryption & Decryption (ECB Mode) ----------------------------------

    def _encrypt_block(self, plaintext_block: bytes, key: bytes) -> bytes:
        """
        Encrypt a single 16-byte block using AES-128.

        Rounds:
            Round 0: AddRoundKey (initial whitening)
            Rounds 1-9: SubBytes → ShiftRows → MixColumns → AddRoundKey
            Round 10: SubBytes → ShiftRows → AddRoundKey (no MixColumns)
        """
        if len(plaintext_block) != 16 or len(key) != 16:
            raise ValueError("Block and key must both be exactly 16 bytes")

        round_keys = self._key_expansion(key)
        state = list(plaintext_block)

        # Round 0: initial AddRoundKey
        state = self._add_round_key(state, round_keys[0])

        # Rounds 1 through 9
        for r in range(1, 10):
            state = self._sub_bytes(state)
            state = self._shift_rows(state)
            state = self._mix_columns(state)
            state = self._add_round_key(state, round_keys[r])

        # Round 10 (final): no MixColumns
        state = self._sub_bytes(state)
        state = self._shift_rows(state)
        state = self._add_round_key(state, round_keys[10])

        return bytes(state)

    def _decrypt_block(self, ciphertext_block: bytes, key: bytes) -> bytes:
        """
        Decrypt a single 16-byte AES-128 block (Equivalent Inverse Cipher).

        Rounds (in reverse):
            Round 0:  AddRoundKey
            Rounds 1-9: InvShiftRows → InvSubBytes → AddRoundKey → InvMixColumns
            Round 10: InvShiftRows → InvSubBytes → AddRoundKey
        """
        round_keys = self._key_expansion(key)
        state = list(ciphertext_block)

        # Round 10 reverse: AddRoundKey with last round key
        state = self._add_round_key(state, round_keys[10])

        # Rounds 9 through 1 in reverse
        for r in range(9, 0, -1):
            state = self._inv_shift_rows(state)
            state = self._inv_sub_bytes(state)
            state = self._add_round_key(state, round_keys[r])
            state = self._inv_mix_columns(state)

        # Round 0 reverse
        state = self._inv_shift_rows(state)
        state = self._inv_sub_bytes(state)
        state = self._add_round_key(state, round_keys[0])

        return bytes(state)

    def encrypt(self, plaintext: bytes, key: bytes) -> bytes:
        """
        Encrypt arbitrary-length data using AES-128 in ECB mode with PKCS#7 padding.

        PKCS#7 Padding: If the message is not a multiple of 16 bytes,
        append N bytes each with value N, where N = 16 - (len % 16).
        If already a multiple, append a full block of 0x10 bytes.
        """
        # PKCS#7 padding
        pad_len = 16 - (len(plaintext) % 16)
        padded = plaintext + bytes([pad_len] * pad_len)

        ciphertext = b''
        for i in range(0, len(padded), 16):
            ciphertext += self._encrypt_block(padded[i:i+16], key)
        return ciphertext

    def decrypt(self, ciphertext: bytes, key: bytes) -> bytes:
        """
        Decrypt AES-128 ECB ciphertext and strip PKCS#7 padding.
        """
        if len(ciphertext) % 16 != 0:
            raise ValueError("Ciphertext length must be a multiple of 16 bytes")

        plaintext = b''
        for i in range(0, len(ciphertext), 16):
            plaintext += self._decrypt_block(ciphertext[i:i+16], key)

        # Strip PKCS#7 padding
        pad_len = plaintext[-1]
        if pad_len < 1 or pad_len > 16:
            raise ValueError("Invalid PKCS#7 padding")
        return plaintext[:-pad_len]


# ==============================================================================
# SECTION 4: RSA DIGITAL SIGNATURE
# ==============================================================================

class RSA:
    """
    RSA Digital Signature Scheme from scratch.

    Key Generation:
        1. Generate two large distinct primes p and q.
        2. Compute n = p * q  (public modulus).
        3. Compute φ(n) = (p-1)(q-1)  (Euler's totient).
        4. Choose public exponent e: typically 65537, must satisfy gcd(e, φ(n)) = 1.
        5. Compute d = e^(-1) mod φ(n)  (private exponent via Extended GCD).

    Signing (private key operation):
        signature = hash(message)^d mod n

    Verification (public key operation):
        m_recovered = signature^e mod n
        valid if m_recovered == hash(message)
    """

    def __init__(self, bits: int = 64):
        """
        Generate an RSA key pair with primes of the given bit size.
        Note: 64-bit primes (128-bit modulus) used for speed in demonstration.
        Production RSA uses ≥2048-bit moduli.
        """
        # (status printed by caller for clean output control)
        e = 65537  # Standard public exponent (Fermat prime F4)

        # Generate suitable primes
        for attempt in range(100):
            p = generate_prime(bits)
            q = generate_prime(bits)
            if p == q:
                continue
            n = p * q
            phi = (p - 1) * (q - 1)
            if phi % e == 0:
                continue  # e must not divide φ(n)
            try:
                d = mod_inverse(e, phi)
                break
            except ValueError:
                continue
        else:
            raise RuntimeError("RSA key generation failed after 100 attempts")

        self.n = n          # Public modulus
        self.e = e          # Public exponent
        self.d = d          # Private exponent (kept secret)
        self.p = p          # Prime factor p (kept secret)
        self.q = q          # Prime factor q (kept secret)

    def sign(self, message: bytes) -> int:
        """
        Generate an RSA signature for a message.

        Process:
            1. Hash the message with custom SHA-512.
            2. Interpret hash as integer h.
            3. Reduce h mod n to fit the modulus.
            4. Compute signature s = h^d mod n.
        """
        h_bytes = SHA512.hash(message)
        h_int = int.from_bytes(h_bytes, 'big') % self.n
        signature = mod_exp(h_int, self.d, self.n)  # Private key operation
        return signature

    def verify(self, message: bytes, signature: int) -> bool:
        """
        Verify an RSA signature.

        Process:
            1. Recover hash: h_recovered = signature^e mod n.
            2. Compute expected hash: h_expected = SHA-512(message) mod n.
            3. Signature is valid iff h_recovered == h_expected.
        """
        h_bytes = SHA512.hash(message)
        h_expected = int.from_bytes(h_bytes, 'big') % self.n
        h_recovered = mod_exp(signature, self.e, self.n)  # Public key operation
        return h_recovered == h_expected


# ==============================================================================
# SECTION 5: HMAC — CHALLENGE-RESPONSE AUTHENTICATION
# ==============================================================================

class HMAC:
    """
    HMAC (Hash-based Message Authentication Code) using custom SHA-512.

    HMAC Formula (RFC 2104):
        HMAC(K, m) = H((K' XOR opad) || H((K' XOR ipad) || m))

    Where:
        K' = K padded/truncated to block size B (= 128 bytes for SHA-512)
        ipad = 0x36 repeated B times
        opad = 0x5C repeated B times
        H   = our custom SHA-512
        ||  = concatenation

    Security: Provides message authentication — requires knowledge of K
    to produce a valid MAC. Resistant to length-extension attacks.
    """

    BLOCK_SIZE = 128  # SHA-512 block size in bytes

    @classmethod
    def compute(cls, key: bytes, message: bytes) -> bytes:
        """
        Compute HMAC-SHA-512(key, message).
        """
        # Step 1: Normalize key to block size
        if len(key) > cls.BLOCK_SIZE:
            key = SHA512.hash(key)  # Hash if key is too long
        key = key.ljust(cls.BLOCK_SIZE, b'\x00')  # Zero-pad if too short

        # Step 2: Compute inner and outer padded keys
        ipad = bytes([k ^ 0x36 for k in key])  # K XOR 0x36...
        opad = bytes([k ^ 0x5C for k in key])  # K XOR 0x5C...

        # Step 3: Inner hash: H(ipad || message)
        inner = SHA512.hash(ipad + message)

        # Step 4: Outer hash: H(opad || inner)
        outer = SHA512.hash(opad + inner)

        return outer


class ChallengeResponseAuth:
    """
    Challenge-Response Authentication Protocol using HMAC-SHA-512.

    Protocol:
        1. Server sends a random nonce (challenge) to the client.
        2. Client computes: response = HMAC(shared_password, challenge)
        3. Server computes its own: expected = HMAC(stored_password, challenge)
        4. Server verifies: response == expected (constant-time comparison)
        5. Never transmit the password in plaintext.

    Security advantages:
        - Password never sent over the network.
        - Replay attacks prevented: new nonce for each session.
        - Brute force requires HMAC-SHA-512 inversion.
    """

    def __init__(self):
        """Initialize user registry storing raw password bytes (for server-side HMAC)."""
        self._user_db = {}  # username -> bytes (raw UTF-8 password for HMAC)

    def register(self, username: str, password: str):
        """
        Register a user.
        Stores the raw password so the server can reproduce HMAC(password, challenge).
        In a real system you would store a slow hash (bcrypt/Argon2) and derive a
        consistent HMAC key from it, but this keeps the protocol transparent for education.
        """
        self._user_db[username] = password.encode('utf-8')

    def generate_challenge(self) -> bytes:
        """Generate a 128-bit random nonce for this authentication round."""
        nonce = random.getrandbits(128).to_bytes(16, 'big')
        return nonce

    def compute_response(self, password: str, challenge: bytes) -> bytes:
        """
        Client-side: compute HMAC response to the server challenge.
        The client never sends the password — only this derived MAC.
        response = HMAC-SHA-512(password, challenge)
        """
        return HMAC.compute(password.encode('utf-8'), challenge)

    def verify(self, username: str, challenge: bytes, response: bytes) -> bool:
        """
        Server-side: verify the client's HMAC response.

        The server uses its OWN stored password to compute the expected MAC.
        It never receives the plaintext password from the client.

        Steps:
            1. Look up stored password for username.
            2. Server computes: expected = HMAC(stored_password, challenge)
            3. Compare expected vs received using constant-time comparison.
        """
        if username not in self._user_db:
            return False

        # Server independently computes the expected response
        stored_password = self._user_db[username]
        expected = HMAC.compute(stored_password, challenge)

        # Constant-time comparison — prevents timing side-channel attacks
        if len(expected) != len(response):
            return False
        diff = 0
        for e, r in zip(expected, response):
            diff |= (e ^ r)
        return diff == 0


# ==============================================================================
# SECTION 6: INTERACTIVE MAIN SESSION
# ==============================================================================

def print_banner():
    """Print a styled banner for the interactive session."""
    banner = """
╔══════════════════════════════════════════════════════════════════╗
║          ZeroTrace — Cryptographic Security Suite                ║
║                                                                  ║
╠══════════════════════════════════════════════════════════════════╣
║  Components:                                                     ║
║    [1] SHA-512    — Custom NIST-compliant hash function          ║
║    [2] Diffie-Hellman — Key exchange with prime generation       ║
║    [3] AES-128    — Block cipher with GF(2^8) math.              ║
║    [4] RSA        — Digital signatures with Miller-Rabin         ║
║    [5] HMAC       — Challenge-Response authentication            ║
╚══════════════════════════════════════════════════════════════════╝
"""
    print(banner)


def section_header(title: str):
    """Print a formatted section divider."""
    print(f"\n{'='*66}")
    print(f"  {title}")
    print(f"{'='*66}")


def demo_sha512():
    """Interactive SHA-512 demonstration."""
    section_header("STEP 0: SHA-512 Hash Demonstration")
    print("  Hash any text using the custom SHA-512 implementation.")
    user_input = input("  Input text (press Enter for default 'Hello, ZeroTrace!'): ").strip()
    if not user_input:
        user_input = "Hello, ZeroTrace!"
    data = user_input.encode('utf-8')
    digest = SHA512.hexdigest(data)
    print(f"\n  Input  : {user_input!r}")
    print(f"  Digest : {digest[:64]}")
    print(f"           {digest[64:]}")
    print(f"  Length : 512 bits (64 bytes)")


def demo_dh_key_exchange():
    """
    Interactive Diffie-Hellman Key Exchange between Alice and Bob.
    Returns the AES key derived from the shared secret.
    """
    section_header("STEP 1: Diffie-Hellman Key Exchange (Alice <-> Bob)")
    print("  Generating a 64-bit prime p and performing DH key exchange.")
    print("  (64-bit keys are used here for demonstration speed; production uses >= 2048 bits)\n")

    alice = DiffieHellman(bits=64)
    bob   = DiffieHellman(prime=alice.p, generator=alice.g)

    print(f"  Group prime p     : {alice.p}")
    print(f"  Generator g       : {alice.g}")
    print(f"  Alice public key  : {alice.public}")
    print(f"  Bob   public key  : {bob.public}")

    # Each party computes the same shared secret from the other's public key
    alice_secret = alice.compute_shared_secret(bob.public)
    bob_secret   = bob.compute_shared_secret(alice.public)

    assert alice_secret == bob_secret, "ERROR: Shared secrets do not match!"
    print(f"  Shared secret     : {alice_secret}")
    print(f"  Match             : OK — both parties computed g^(ab) mod p independently")

    # Derive AES-128 key: K = SHA-512(shared_secret)[0:16]
    aes_key = alice.derive_aes_key(alice_secret)
    print(f"  AES-128 key (KDF) : {aes_key.hex()}")

    return aes_key


def demo_aes_encryption(aes_key: bytes):
    """
    Interactive AES-128 encryption and decryption of a user-supplied message.
    Returns the plaintext message for use in RSA signing.
    """
    section_header("STEP 2: AES-128 Encryption / Decryption")
    print("  Encrypting your message with AES-128 using the DH-derived key.\n")

    message_str = input("  Message to encrypt (press Enter for default): ").strip()
    if not message_str:
        message_str = "Confidential: ZeroTrace Security Suite v1.0"

    plaintext = message_str.encode('utf-8')
    aes = AES128()

    t0 = time.time()
    ciphertext = aes.encrypt(plaintext, aes_key)
    enc_time = (time.time() - t0) * 1000

    t0 = time.time()
    decrypted = aes.decrypt(ciphertext, aes_key)
    dec_time = (time.time() - t0) * 1000

    print(f"\n  Plaintext   : {message_str!r}")
    print(f"  Key (hex)   : {aes_key.hex()}")
    hex_ct = ciphertext.hex()
    print(f"  Ciphertext  : {hex_ct[:48]}")
    if len(hex_ct) > 48:
        print(f"                {hex_ct[48:]}")
    print(f"  Blocks      : {len(ciphertext)//16} x 128-bit  ({len(ciphertext)} bytes with PKCS#7 padding)")
    print(f"  Encrypt     : {enc_time:.2f} ms   |   Decrypt : {dec_time:.2f} ms")

    if decrypted == plaintext:
        print(f"  Decrypted   : {decrypted.decode('utf-8')!r}")
        print(f"  Result      : OK — plaintext fully recovered")
    else:
        print("  Result      : ERROR — decryption mismatch!")

    return plaintext


def demo_rsa_signature(message: bytes):
    """
    Interactive RSA digital signature generation and verification,
    including a tamper-detection demonstration.
    """
    section_header("STEP 3: RSA Digital Signature")
    print("  Generating a 128-bit RSA key pair (2 x 64-bit primes via Miller-Rabin).")
    print("  (128-bit modulus used for demo speed; production uses >= 2048 bits)\n")

    rsa = RSA(bits=64)

    print(f"  Public key  n   : {rsa.n}")
    print(f"  Public key  e   : {rsa.e}  (Fermat prime F4 = 2^16 + 1)")
    print(f"  Private key d   : {rsa.d}  [secret]")
    print(f"  Primes  (p, q)  : ({rsa.p}, {rsa.q})  [secret]")

    msg_str = message.decode('utf-8', errors='replace')
    print(f"\n  Message         : {msg_str!r}")

    # Sign with private key d
    signature = rsa.sign(message)
    print(f"  Signature       : {signature}")

    # Verify with public key e
    valid = rsa.verify(message, signature)
    print(f"  Verification    : {'OK — signature is authentic' if valid else 'FAIL'}")

    # Tamper detection test
    tampered_msg = message + b" [TAMPERED]"
    tampered_valid = rsa.verify(tampered_msg, signature)
    print(f"\n  Tampered msg    : {tampered_msg.decode()!r}")
    print(f"  Verification    : {'FAIL (unexpected!)' if tampered_valid else 'REJECTED — tampering detected'}")


def demo_hmac_auth():
    """Interactive HMAC Challenge-Response authentication session."""
    section_header("STEP 4: HMAC Challenge-Response Authentication")
    print("  The server issues a one-time nonce; the client proves knowledge of the")
    print("  password via HMAC without ever transmitting it in plaintext.\n")

    auth = ChallengeResponseAuth()

    # --- Registration ---
    print("  [ Registration ]")
    username = input("  Choose a username : ").strip() or "alice"
    password = input("  Choose a password : ").strip() or "s3cr3tP@ss"
    auth.register(username, password)
    print(f"  User '{username}' registered (password stored server-side only).")

    # --- Correct login ---
    print(f"\n  [ Login Attempt ]")
    print(f"  Username to log in as (registered user is '{username}')")
    attempt_user = input(f"  Username          : ").strip() or username
    attempt_pass = input(f"  Password          : ").strip() or password

    challenge = auth.generate_challenge()           # server -> client
    response  = auth.compute_response(attempt_pass, challenge)  # client -> server

    print(f"  Server challenge  : {challenge.hex()}")
    print(f"  Client response   : {response.hex()[:48]}...  (HMAC-SHA-512)")

    result = auth.verify(attempt_user, challenge, response)  # server verifies
    print(f"  Result            : {'ACCESS GRANTED' if result else 'ACCESS DENIED'}")

    # --- Wrong password test (new session with fresh nonce) ---
    print(f"\n  [ Wrong Password Test ] (new nonce, wrong password -> should be denied)")
    challenge2     = auth.generate_challenge()
    wrong_response = auth.compute_response("wr0ngP@ssword!", challenge2)
    wrong_result   = auth.verify(username, challenge2, wrong_response)
    print(f"  Server challenge  : {challenge2.hex()}")
    print(f"  Client response   : {wrong_response.hex()[:48]}...")
    print(f"  Result            : {'ACCESS DENIED' if not wrong_result else 'ACCESS GRANTED (unexpected!)'}")


def main():
    """
    Main interactive console session demonstrating all four cryptographic pillars.
    Sequence: SHA-512 demo -> DH Key Exchange -> AES Encryption -> RSA Signature -> HMAC Auth
    """
    print_banner()
    print("  This session walks through five cryptographic primitives in sequence.")
    print("  At each prompt you may type your own value or press Enter for the default.\n")
    print("  STEP 0  SHA-512 Hash           — hash any text")
    print("  STEP 1  Diffie-Hellman          — establish a shared AES key")
    print("  STEP 2  AES-128 Encrypt/Decrypt — encrypt a message with the DH key")
    print("  STEP 3  RSA Signature           — sign and verify that message")
    print("  STEP 4  HMAC Auth              — register a user, then log in")
    input("\n  Press Enter to begin...")

    demo_sha512()
    aes_key = demo_dh_key_exchange()
    message = demo_aes_encryption(aes_key)
    demo_rsa_signature(message)
    demo_hmac_auth()

    section_header("SESSION COMPLETE")
    print()
    print("  Pillar             Primitive      Status")
    print("  -------------------------------------------------")
    print("  Confidentiality    AES-128        demonstrated")
    print("  Integrity          SHA-512        demonstrated")
    print("  Authenticity       RSA Signature  demonstrated")
    print("  Authentication     HMAC / CR      demonstrated")
    print()
    print()


if __name__ == "__main__":
    main()

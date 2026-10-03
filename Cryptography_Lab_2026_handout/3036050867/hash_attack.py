"""Task 4 - Hash attacks  (25 points: 3 + 2 + 3 + 7 + 10)

  md5_padding(msg_len)                                       3 points
  md5_compress(state, block)                                 2 points
  md5_hash(data)                                             3 points
  length_extension_forgery(key_len, msg, mac, extra)         7 points
  find_collision(salt, bits)                                 10 points

GOAL:
  4.1 implement MD5 from scratch;
  4.2 forge a valid MAC without knowing the secret key: given
      MAC = MD5(key || msg), the length of the key and a suffix `extra`,
      produce (msg || padding || extra, MD5(key || that));
  4.3 find two different messages with the same 40-bit truncated digest
       MD5(salt || message)[:5] (a birthday attack; hashlib is allowed here);
  4.4 unlock your flag: `mac.flag_ct` is `CRYPTO{h4sh_<your student number>}`
      XORed with the keystream

          SHA-256(b"hash|" + forged_mac)   (repeated),

      so the flag appears exactly when your forged MAC is the right one.

Conventions
  * `md5_padding(msg_len)` returns the whole Merkle-Damgard padding for a
    message of `msg_len` bytes: 0x80, then zero bytes so that the total length
    is 56 modulo 64, then the message length in bits as a 64-bit
    little-endian integer.  The message itself is not part of the result.
  * `md5_compress(state, block)` compresses one 64-byte block into the
    chaining state: `state` is the tuple (a, b, c, d) of four 32-bit
    integers, and the return value is the new tuple.  The initial state is
        (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476).
  * `md5_hash(data)` returns the 16-byte digest as `bytes` (identical to
    `hashlib.md5(data).digest()`).
  * `length_extension_forgery(key_len, msg, mac, extra)` gets the *length* of
    the secret key and the MAC `mac = MD5(key || msg)`; it must return
    `(forged_msg, forged_mac)` with
        forged_msg = msg || padding(key_len + len(msg)) || extra
        forged_mac = MD5(key || forged_msg),
    without ever knowing the key.
  * `find_collision(salt, bits)` must return two *different* byte strings m1
    and m2 with MD5(salt || m1) and MD5(salt || m2) agreeing on their first
    `bits` bits (here `bits` is 40, so `bits // 8` bytes of the digest).

Data in `inputs_task4.json`:

    {"mac": {"key_len": .., "msg": "hex", "tag": "hex", "extra": "hex",
             "flag_ct": "hex"},
     "collision": {"salt": "hex", "bits": 40}}

Run `python3 test.py` to check yourself.  Only the standard library may be
    used (`hashlib` is allowed for the collision search in 4.3, but 4.1 and 4.2
    must be your own MD5).
"""

import struct

IV = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)

K = [
    0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE, 0xF57C0FAF, 0x4787C62A,
    0xA8304613, 0xFD469501, 0x698098D8, 0x8B44F7AF, 0xFFFF5BB1, 0x895CD7BE,
    0x6B901122, 0xFD987193, 0xA679438E, 0x49B40821, 0xF61E2562, 0xC040B340,
    0x265E5A51, 0xE9B6C7AA, 0xD62F105D, 0x02441453, 0xD8A1E681, 0xE7D3FBC8,
    0x21E1CDE6, 0xC33707D6, 0xF4D50D87, 0x455A14ED, 0xA9E3E905, 0xFCEFA3F8,
    0x676F02D9, 0x8D2A4C8A, 0xFFFA3942, 0x8771F681, 0x6D9D6122, 0xFDE5380C,
    0xA4BEEA44, 0x4BDECFA9, 0xF6BB4B60, 0xBEBFBC70, 0x289B7EC6, 0xEAA127FA,
    0xD4EF3085, 0x04881D05, 0xD9D4D039, 0xE6DB99E5, 0x1FA27CF8, 0xC4AC5665,
    0xF4292244, 0x432AFF97, 0xAB9423A7, 0xFC93A039, 0x655B59C3, 0x8F0CCC92,
    0xFFEFF47D, 0x85845DD1, 0x6FA87E4F, 0xFE2CE6E0, 0xA3014314, 0x4E0811A1,
    0xF7537E82, 0xBD3AF235, 0x2AD7D2BB, 0xEB86D391,
]

SHIFT = ([7, 12, 17, 22] * 4 + [5, 9, 14, 20] * 4
         + [4, 11, 16, 23] * 4 + [6, 10, 15, 21] * 4)

MASK = 0xFFFFFFFF


def md5_padding(msg_len):
    """Return the Merkle-Damgard padding bytes for a message of msg_len bytes."""
    # Padding: 0x80, then zeros so total ≡ 56 (mod 64), then 64-bit length in bits
    pad = b'\x80'
    # Number of zero bytes needed: (56 - (msg_len + 1) % 64) % 64
    zeros = (56 - (msg_len + 1) % 64) % 64
    pad += b'\x00' * zeros
    # Append message length in bits as 64-bit little-endian
    pad += struct.pack('<Q', msg_len * 8)
    return pad


def md5_compress(state, block):
    """Compress one 64-byte `block` into the 4-word chaining `state`."""
    a, b, c, d = state
    # Unpack block into 16 little-endian 32-bit words
    M = list(struct.unpack('<16I', block))

    A, B, C, D = a, b, c, d

    for i in range(64):
        if i < 16:
            f = (B & C) | (~B & D)
            g = i
        elif i < 32:
            f = (D & B) | (~D & C)
            g = (5 * i + 1) % 16
        elif i < 48:
            f = B ^ C ^ D
            g = (3 * i + 5) % 16
        else:
            f = C ^ (B | ~D)
            g = (7 * i) % 16

        f = (f + A + K[i] + M[g]) & MASK
        A = D
        D = C
        C = B
        B = (B + ((f << SHIFT[i]) | (f >> (32 - SHIFT[i])))) & MASK

    return ((a + A) & MASK, (b + B) & MASK, (c + C) & MASK, (d + D) & MASK)


def md5_hash(data):
    """Return the 16-byte MD5 digest of `data`."""
    state = IV
    # Process all full 64-byte blocks
    for i in range(0, len(data), 64):
        block = data[i:i + 64]
        if len(block) == 64:
            state = md5_compress(state, block)
        else:
            # Last incomplete block: pad and process
            padded = block + md5_padding(len(data))
            state = md5_compress(state, padded[:64])
            if len(padded) > 64:
                state = md5_compress(state, padded[64:])
            break
    else:
        # Data ended on a block boundary, still need padding
        padded = md5_padding(len(data))
        state = md5_compress(state, padded[:64])
        if len(padded) > 64:
            state = md5_compress(state, padded[64:])

    # Pack state into 16 bytes little-endian
    return struct.pack('<4I', *state)


def length_extension_forgery(key_len, msg, mac, extra):
    """Forge MD5(key || msg || padding || extra) from the MAC of msg.

    Returns the tuple (forged_msg, forged_mac).
    """
    # Step 1: construct the forged message
    pad1 = md5_padding(key_len + len(msg))
    forged_msg = msg + pad1 + extra

    # Step 2: parse the given MAC into the MD5 state (a, b, c, d)
    state = struct.unpack('<4I', mac)

    # Step 3: compute the new total length for padding
    # Data hashed so far (from the original MAC computation): key || msg || pad1
    # New data to continue: extra
    # Total data length: key_len + len(msg) + len(pad1) + len(extra)
    total_len = key_len + len(msg) + len(pad1) + len(extra)

    # Step 4: process extra through the compression function
    # extra starts at a block boundary (because pad1 padded to 64)
    for i in range(0, len(extra), 64):
        block = extra[i:i + 64]
        if len(block) == 64:
            state = md5_compress(state, block)
        else:
            # Last partial block: pad and compress
            padded = block + md5_padding(total_len)
            state = md5_compress(state, padded[:64])
            if len(padded) > 64:
                state = md5_compress(state, padded[64:])
            break
    else:
        # extra ended on block boundary, add padding
        padded = md5_padding(total_len)
        state = md5_compress(state, padded[:64])
        if len(padded) > 64:
            state = md5_compress(state, padded[64:])

    # Pack final state into 16 bytes
    forged_mac = struct.pack('<4I', *state)
    return forged_msg, forged_mac


def find_collision(salt, bits):
    """Return two different messages with the same truncated MD5(salt || m)."""
    import hashlib
    width = bits // 8   # bytes to compare
    seen = {}
    counter = 0
    while True:
        # Use the counter as the message (simple and deterministic)
        m = str(counter).encode()
        h = hashlib.md5(salt + m).digest()[:width]
        if h in seen:
            m2 = m
            m1 = seen[h]
            if m1 != m2:
                return m1, m2
        seen[h] = m
        counter += 1


def get_student_number():
    # TODO: Fill your student number here
    return "3036050867"

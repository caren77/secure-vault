"""
SM3 Hash Algorithm Implementation
GB/T 32905-2016
"""

import struct


# SM3 Constants
T = [0x79cc4519] * 16 + [0x7a879d8a] * 48


def _rotl(x, n):
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _ff(x, y, z, j):
    if j < 16:
        return x ^ y ^ z
    return (x & y) | (x & z) | (y & z)


def _gg(x, y, z, j):
    if j < 16:
        return x ^ y ^ z
    return (x & y) | (~x & z)


def _p0(x):
    return x ^ _rotl(x, 9) ^ _rotl(x, 17)


def _p1(x):
    return x ^ _rotl(x, 15) ^ _rotl(x, 23)


def _pad(msg: bytes) -> bytes:
    length = len(msg) * 8
    msg += b'\x80'
    msg += b'\x00' * ((56 - len(msg) % 64) % 64)
    msg += struct.pack('>Q', length)
    return msg


def _compress(v: list, b: bytes) -> list:
    w = list(struct.unpack('>16I', b))
    for j in range(16, 68):
        w.append(_p1(w[j-16] ^ w[j-9] ^ _rotl(w[j-3], 15))
                 ^ _rotl(w[j-13], 7) ^ w[j-6])
    w1 = [w[j] ^ w[j+4] for j in range(64)]

    a, b_, c, d, e, f, g, h = v

    for j in range(64):
        ss1 = _rotl((_rotl(a, 12) + e + _rotl(T[j], j % 32)) & 0xFFFFFFFF, 7)
        ss2 = ss1 ^ _rotl(a, 12)
        tt1 = (_ff(a, b_, c, j) + d + ss2 + w1[j]) & 0xFFFFFFFF
        tt2 = (_gg(e, f, g, j) + h + ss1 + w[j]) & 0xFFFFFFFF
        d = c
        c = _rotl(b_, 9)
        b_ = a
        a = tt1
        h = g
        g = _rotl(f, 19)
        f = e
        e = _p0(tt2)

    return [
        (v[0] ^ a) & 0xFFFFFFFF,
        (v[1] ^ b_) & 0xFFFFFFFF,
        (v[2] ^ c) & 0xFFFFFFFF,
        (v[3] ^ d) & 0xFFFFFFFF,
        (v[4] ^ e) & 0xFFFFFFFF,
        (v[5] ^ f) & 0xFFFFFFFF,
        (v[6] ^ g) & 0xFFFFFFFF,
        (v[7] ^ h) & 0xFFFFFFFF,
    ]


IV = [
    0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
    0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e,
]


def sm3_hash(msg: bytes) -> bytes:
    """Compute SM3 hash of msg, returns 32-byte digest."""
    msg = _pad(msg)
    v = IV[:]
    for i in range(0, len(msg), 64):
        v = _compress(v, msg[i:i+64])
    return struct.pack('>8I', *v)


def sm3_hex(msg: bytes) -> str:
    return sm3_hash(msg).hex()


if __name__ == '__main__':
    # Test vector from GM/T standard
    # SM3("abc") = 66c7f0f4 62eeedd9 d1f2d46b dc10e4e2 4167c487 5cf2f7a2 297da02b 8f4ba8e0
    result = sm3_hex(b'abc')
    expected = '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0'
    print(f'SM3("abc") = {result}')
    print(f'Expected   = {expected}')
    print(f'PASS: {result == expected}')

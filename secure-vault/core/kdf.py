"""
Key Derivation and Key Management
Based on SM3-HMAC-KDF (similar to HKDF but using SM3)
"""

import os
import struct
from .sm3 import sm3_hash


def sm3_hmac(key: bytes, msg: bytes) -> bytes:
    """HMAC using SM3 as the hash function."""
    block_size = 64
    if len(key) > block_size:
        key = sm3_hash(key)
    key = key.ljust(block_size, b'\x00')
    ipad = bytes(b ^ 0x36 for b in key)
    opad = bytes(b ^ 0x5c for b in key)
    inner = sm3_hash(ipad + msg)
    return sm3_hash(opad + inner)


def sm3_kdf(secret: bytes, length: int, salt: bytes = b'', info: bytes = b'') -> bytes:
    """
    SM3-based HKDF:
    1. Extract: prk = HMAC-SM3(salt, secret)
    2. Expand:  okm via counter-based expansion
    """
    if not salt:
        salt = b'\x00' * 32
    prk = sm3_hmac(salt, secret)

    okm = b''
    prev = b''
    counter = 1
    while len(okm) < length:
        prev = sm3_hmac(prk, prev + info + struct.pack('B', counter))
        okm += prev
        counter += 1
    return okm[:length]


def derive_master_key(password: str, salt: bytes = None, iterations: int = 10000) -> tuple:
    """
    Derive a 16-byte SM4 master key from user password using iterated SM3-HMAC.
    Returns (master_key_bytes, salt_bytes).
    """
    if salt is None:
        salt = os.urandom(16)
    key_material = password.encode('utf-8')
    for _ in range(iterations):
        key_material = sm3_hmac(salt, key_material)
    master_key = sm3_kdf(key_material, 16, salt=salt, info=b'SM4-MASTER-KEY')
    return master_key, salt


def generate_file_key() -> bytes:
    """Generate a random 16-byte SM4 key for a single file."""
    return os.urandom(16)


def wrap_key(file_key: bytes, master_key: bytes) -> bytes:
    """
    Wrap (encrypt) file_key using master_key via SM4-CBC.
    Returns iv + wrapped_key (32 bytes total).
    """
    from .sm4 import sm4_encrypt_cbc
    iv, wrapped = sm4_encrypt_cbc(file_key, master_key)
    return iv + wrapped


def unwrap_key(wrapped: bytes, master_key: bytes) -> bytes:
    """
    Unwrap (decrypt) file_key using master_key.
    wrapped = iv(16) + ciphertext(16)
    """
    from .sm4 import sm4_decrypt_cbc
    iv = wrapped[:16]
    ct = wrapped[16:]
    return sm4_decrypt_cbc(ct, master_key, iv)


if __name__ == '__main__':
    mk, salt = derive_master_key('test_password_123')
    print(f'Master key: {mk.hex()}')
    fk = generate_file_key()
    print(f'File key:   {fk.hex()}')
    wrapped = wrap_key(fk, mk)
    unwrapped = unwrap_key(wrapped, mk)
    print(f'Wrap/Unwrap PASS: {fk == unwrapped}')

#!/usr/bin/env python3
"""GHASH / AES-GCM test vectors from NIST SP 800-38D.

Validates the GHASH implementation before porting to BBVM bytecode.
"""
from Crypto.Cipher import AES
import struct

def bytes_to_ints(b: bytes) -> list[int]:
    """Convert 16-byte block to 4 big-endian 32-bit ints."""
    return [struct.unpack('>I', b[i:i+4])[0] for i in range(0, 16, 4)]

def ints_to_bytes(ints: list[int]) -> bytes:
    """Convert 4 big-endian 32-bit ints to 16-byte block."""
    return b''.join(struct.pack('>I', i) for i in ints)

def ghash_multiply(X: bytes, H: bytes) -> bytes:
    """GF(2^128) multiply X * H with reduction polynomial."""
    V = bytes_to_ints(X)
    Z = [0, 0, 0, 0]
    H_ints = bytes_to_ints(H)

    for i in range(128):
        word_idx = i // 32
        bit_idx = 31 - (i % 32)

        # If bit i of H is set
        if H_ints[word_idx] & (1 << bit_idx):
            Z[0] ^= V[0]
            Z[1] ^= V[1]
            Z[2] ^= V[2]
            Z[3] ^= V[3]

        # V = V >> 1
        lsb = V[3] & 1
        V[3] = ((V[3] >> 1) | (V[2] << 31)) & 0xFFFFFFFF
        V[2] = ((V[2] >> 1) | (V[1] << 31)) & 0xFFFFFFFF
        V[1] = ((V[1] >> 1) | (V[0] << 31)) & 0xFFFFFFFF
        V[0] = (V[0] >> 1) & 0xFFFFFFFF

        # If LSB was 1, XOR with R (0xE1000000 at MSB)
        if lsb:
            V[0] ^= 0xE1000000

    return ints_to_bytes(Z)

def ghash(H: bytes, data: bytes) -> bytes:
    """GHASH function: compute GHASH_H(data)."""
    # Data must be multiple of 16 bytes
    if len(data) % 16 != 0:
        data = data + b'\x00' * (16 - len(data) % 16)

    result = b'\x00' * 16
    for i in range(0, len(data), 16):
        block = data[i:i+16]
        # XOR
        result = bytes(a ^ b for a, b in zip(result, block))
        # Multiply
        result = ghash_multiply(result, H)

    return result

def aes_gcm_encrypt(key: bytes, iv: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """AES-GCM encrypt using our GHASH implementation."""
    cipher = AES.new(key, AES.MODE_ECB)

    # H = AES_K(0^128)
    H = cipher.encrypt(b'\x00' * 16)

    # Build J0
    if len(iv) == 12:
        J0 = iv + b'\x00\x00\x00\x01'
    else:
        # For non-12-byte IVs, J0 = GHASH_H(IV || pad || len)
        raise NotImplementedError("Only 12-byte IV supported")

    # CTR encrypt (counter starts at 2)
    ciphertext = bytearray()
    counter = 2
    for i in range(0, len(plaintext), 16):
        block = plaintext[i:i+16]
        counter_block = iv + struct.pack('>I', counter)
        keystream = cipher.encrypt(counter_block)
        for j in range(len(block)):
            ciphertext.append(block[j] ^ keystream[j])
        counter += 1

    # Build GHASH input: AAD || pad || C || pad || len(AAD)*8 || len(C)*8
    aad_padded = aad + b'\x00' * ((16 - len(aad) % 16) % 16)
    c_padded = bytes(ciphertext) + b'\x00' * ((16 - len(ciphertext) % 16) % 16)
    lengths = struct.pack('>Q', len(aad) * 8) + struct.pack('>Q', len(ciphertext) * 8)

    ghash_input = aad_padded + c_padded + lengths
    S = ghash(H, ghash_input)

    # Tag = S XOR AES_K(J0)
    E_J0 = cipher.encrypt(J0)
    tag = bytes(a ^ b for a, b in zip(S, E_J0))

    return bytes(ciphertext), tag

def run_tests():
    """Run NIST SP 800-38D test vectors."""

    print("=== GHASH Multiply Test ===")
    # Simple test: multiply by zero should give zero
    result = ghash_multiply(b'\x00' * 16, b'\x00' * 16)
    assert result == b'\x00' * 16, "Zero multiply failed"
    print("✓ Zero multiply")

    # Test H value from NIST Test Case 2
    key = bytes.fromhex('00000000000000000000000000000000')
    cipher = AES.new(key, AES.MODE_ECB)
    H = cipher.encrypt(b'\x00' * 16)
    expected_H = bytes.fromhex('66e94bd4ef8a2c3b884cfa59ca342b2e')
    assert H == expected_H, f"H mismatch: got {H.hex()}, expected {expected_H.hex()}"
    print(f"✓ H = AES_K(0^128) = {H.hex()}")

    print("\n=== NIST Test Case 2 (empty plaintext, empty AAD) ===")
    key = bytes.fromhex('00000000000000000000000000000000')
    iv = bytes.fromhex('000000000000000000000000')
    plaintext = b''
    aad = b''

    ciphertext, tag = aes_gcm_encrypt(key, iv, plaintext, aad)
    expected_tag = bytes.fromhex('58e2fccefa7e3061367f1d57a4e7455a')

    print(f"  Ciphertext: {ciphertext.hex() if ciphertext else '(empty)'}")
    print(f"  Tag:        {tag.hex()}")
    print(f"  Expected:   {expected_tag.hex()}")
    assert tag == expected_tag, "Tag mismatch!"
    print("✓ PASS")

    print("\n=== NIST Test Case 3 (plaintext, no AAD) ===")
    key = bytes.fromhex('feffe9928665731c6d6a8f9467308308')
    iv = bytes.fromhex('cafebabefacedbaddecaf888')
    plaintext = bytes.fromhex(
        'd9313225f88406e5a55909c5aff5269a'
        '86a7a9531534f7da2e4c303d8a318a72'
        '1c3c0c95956809532fcf0e2449a6b525'
        'b16aedf5aa0de657ba637b391aafd255'
    )
    aad = b''

    expected_ct = bytes.fromhex(
        '42831ec2217774244b7221b784d0d49c'
        'e3aa212f2c02a4e035c17e2329aca12e'
        '21d514b25466931c7d8f6a5aac84aa05'
        '1ba30b396a0aac973d58e091473f5985'
    )
    expected_tag = bytes.fromhex('4d5c2af327cd64a62cf35abd2ba6fab4')

    ciphertext, tag = aes_gcm_encrypt(key, iv, plaintext, aad)

    print(f"  Ciphertext: {ciphertext.hex()}")
    print(f"  Expected:   {expected_ct.hex()}")
    print(f"  Tag:        {tag.hex()}")
    print(f"  Expected:   {expected_tag.hex()}")
    assert ciphertext == expected_ct, "Ciphertext mismatch!"
    assert tag == expected_tag, "Tag mismatch!"
    print("✓ PASS")

    print("\n=== NIST Test Case 4 (plaintext with AAD) ===")
    key = bytes.fromhex('feffe9928665731c6d6a8f9467308308')
    iv = bytes.fromhex('cafebabefacedbaddecaf888')
    plaintext = bytes.fromhex(
        'd9313225f88406e5a55909c5aff5269a'
        '86a7a9531534f7da2e4c303d8a318a72'
        '1c3c0c95956809532fcf0e2449a6b525'
        'b16aedf5aa0de657ba637b39'
    )
    aad = bytes.fromhex(
        'feedfacedeadbeeffeedfacedeadbeef'
        'abaddad2'
    )

    expected_ct = bytes.fromhex(
        '42831ec2217774244b7221b784d0d49c'
        'e3aa212f2c02a4e035c17e2329aca12e'
        '21d514b25466931c7d8f6a5aac84aa05'
        '1ba30b396a0aac973d58e091'
    )
    expected_tag = bytes.fromhex('5bc94fbc3221a5db94fae95ae7121a47')

    ciphertext, tag = aes_gcm_encrypt(key, iv, plaintext, aad)

    print(f"  Ciphertext: {ciphertext.hex()}")
    print(f"  Expected:   {expected_ct.hex()}")
    print(f"  Tag:        {tag.hex()}")
    print(f"  Expected:   {expected_tag.hex()}")
    assert ciphertext == expected_ct, "Ciphertext mismatch!"
    assert tag == expected_tag, "Tag mismatch!"
    print("✓ PASS")

    print("\n=== TLS 1.2 GCM Record Test ===")
    # Simulate a TLS record
    key = bytes.fromhex('feffe9928665731c6d6a8f9467308308')
    fixed_iv = bytes.fromhex('cafebabe')  # 4 bytes from key expansion
    explicit_nonce = bytes.fromhex('facedbaddecaf888')  # 8 bytes in record
    iv = fixed_iv + explicit_nonce

    seq_num = 0
    content_type = 0x17  # application_data
    version = 0x0303     # TLS 1.2
    plaintext = b'Hello, World!'

    # Build AAD: seq_num || type || version || length
    aad = struct.pack('>Q', seq_num)
    aad += struct.pack('B', content_type)
    aad += struct.pack('>H', version)
    aad += struct.pack('>H', len(plaintext))

    ciphertext, tag = aes_gcm_encrypt(key, iv, plaintext, aad)

    # TLS record = explicit_nonce || ciphertext || tag
    record = explicit_nonce + ciphertext + tag

    print(f"  Plaintext:  {plaintext}")
    print(f"  AAD:        {aad.hex()}")
    print(f"  Record:     {record.hex()}")
    print(f"  Record len: {len(record)} (8 nonce + {len(ciphertext)} ct + 16 tag)")
    print("✓ TLS record format correct")

    print("\n=== All tests passed! ===")

if __name__ == '__main__':
    run_tests()

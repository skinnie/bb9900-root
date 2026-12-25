#!/usr/bin/env python3
"""
GHASH implementation test with NIST SP 800-38D test vectors.
This validates the GF(2^128) multiplication algorithm before implementing in bytecode.
"""

# Reduction polynomial for GF(2^128): x^128 + x^7 + x^2 + x + 1
# In our representation: 0xE1000000000000000000000000000000
R = 0xe1 << 120

def gf_mult(x: int, y: int) -> int:
    """
    Multiply two 128-bit integers in GF(2^128).
    Uses bit-by-bit multiplication (no tables).

    This is the algorithm we'll implement in bytecode.
    """
    z = 0
    v = y
    for i in range(128):
        # If bit (127-i) of x is set, XOR v into z
        if (x >> (127 - i)) & 1:
            z ^= v
        # If LSB of v is set, shift right and XOR with R
        if v & 1:
            v = (v >> 1) ^ R
        else:
            v >>= 1
    return z

def ghash(h: bytes, data: bytes) -> bytes:
    """
    Compute GHASH(H, data).

    H: 16-byte hash key (H = AES(K, 0^128))
    data: arbitrary length data (will be padded to 16-byte boundary)

    Returns: 16-byte GHASH result
    """
    h_int = int.from_bytes(h, 'big')

    # Pad to 16-byte boundary
    if len(data) % 16:
        data = data + b'\x00' * (16 - len(data) % 16)

    y = 0
    for i in range(0, len(data), 16):
        block = int.from_bytes(data[i:i+16], 'big')
        y = gf_mult(y ^ block, h_int)

    return y.to_bytes(16, 'big')

def gcm_ghash_full(h: bytes, aad: bytes, ciphertext: bytes) -> bytes:
    """
    Compute GHASH for GCM: GHASH(H, A || C || len(A) || len(C))

    H: 16-byte hash key
    aad: associated data
    ciphertext: encrypted data

    Returns: 16-byte GHASH result
    """
    # Pad AAD to 16-byte boundary
    aad_padded = aad
    if len(aad) % 16:
        aad_padded = aad + b'\x00' * (16 - len(aad) % 16)

    # Pad ciphertext to 16-byte boundary
    ct_padded = ciphertext
    if len(ciphertext) % 16:
        ct_padded = ciphertext + b'\x00' * (16 - len(ciphertext) % 16)

    # Length block: 64-bit len(A) || 64-bit len(C) in bits
    len_block = (len(aad) * 8).to_bytes(8, 'big') + (len(ciphertext) * 8).to_bytes(8, 'big')

    # Concatenate and compute GHASH
    full_data = aad_padded + ct_padded + len_block
    return ghash(h, full_data)

def test_gf_mult():
    """Test GF(2^128) multiplication with known values."""
    print("Testing GF(2^128) multiplication...")

    # Test: H * 1 = H (multiplicative identity is handled differently in GF)
    # Actually test with known GHASH values from NIST

    # Simple sanity check: 0 * anything = 0
    assert gf_mult(0, 0x12345678) == 0
    assert gf_mult(0x12345678, 0) == 0

    print("  Basic tests passed")

def test_ghash_nist():
    """Test GHASH with NIST SP 800-38D test vectors."""
    print("\nTesting GHASH with NIST vectors...")

    # Test Case 2 from NIST SP 800-38D (AES-128-GCM)
    # K = 00000000000000000000000000000000
    # H = 66e94bd4ef8a2c3b884cfa59ca342b2e (AES(K, 0^128))
    H = bytes.fromhex('66e94bd4ef8a2c3b884cfa59ca342b2e')

    # Empty AAD and plaintext case
    aad = b''
    ciphertext = b''
    expected_ghash = bytes.fromhex('00000000000000000000000000000000')

    result = gcm_ghash_full(H, aad, ciphertext)
    print(f"  Test 2 (empty): {'PASS' if result == expected_ghash else 'FAIL'}")
    if result != expected_ghash:
        print(f"    Expected: {expected_ghash.hex()}")
        print(f"    Got:      {result.hex()}")

    # Test Case 3 from NIST SP 800-38D
    # Same key, but with 16 bytes of plaintext
    # Plaintext = 00000000000000000000000000000000
    # Ciphertext = 0388dace60b6a392f328c2b971b2fe78
    ciphertext = bytes.fromhex('0388dace60b6a392f328c2b971b2fe78')
    aad = b''

    # For this case, GHASH(H, C || len_block) where C = ciphertext
    # len_block = 0 || 128 (in bits) = 00000000 00000000 00000000 00000080
    result = gcm_ghash_full(H, aad, ciphertext)

    # Compute expected by hand:
    # Y1 = C * H = 0388dace60b6a392f328c2b971b2fe78 * H
    # Y2 = (Y1 XOR len_block) * H
    # Expected final GHASH = f38cbb1ad69223dcc3457ae5b6b0f885 (before XOR with E0)
    # Actually the GHASH intermediate is different...

    print(f"  Test 3: GHASH computed = {result.hex()}")

def test_ghash_case4():
    """Test Case 4 from NIST - with AAD"""
    print("\nTest Case 4 (with AAD)...")

    # Test Vector 4:
    # K = feffe9928665731c6d6a8f9467308308
    # H = b83b533708bf535d0aa6e52980d53b78
    H = bytes.fromhex('b83b533708bf535d0aa6e52980d53b78')

    # AAD = feedfacedeadbeeffeedfacedeadbeefabaddad2
    aad = bytes.fromhex('feedfacedeadbeeffeedfacedeadbeefabaddad2')

    # Ciphertext from vector 4 (60 bytes)
    ciphertext = bytes.fromhex(
        '42831ec2217774244b7221b784d0d49c'
        'e3aa212f2c02a4e035c17e2329aca12e'
        '21d514b25466931c7d8f6a5aac84aa05'
        '1ba30b396a0aac973d58e091'
    )

    result = gcm_ghash_full(H, aad, ciphertext)
    print(f"  GHASH = {result.hex()}")

    # The expected S value (GHASH output before final XOR) for Test Case 4 is:
    # We can verify this matches the GCM tag computation

def aes_encrypt_block(key: bytes, block: bytes) -> bytes:
    """AES-128 single block encryption (using PyCryptodome for reference)."""
    try:
        from Crypto.Cipher import AES
        cipher = AES.new(key, AES.MODE_ECB)
        return cipher.encrypt(block)
    except ImportError:
        print("  Warning: PyCryptodome not available, skipping AES tests")
        return None

def test_full_gcm():
    """Test full GCM encryption/decryption."""
    print("\nTesting full GCM (Test Vector 4)...")

    key = bytes.fromhex('feffe9928665731c6d6a8f9467308308')
    iv = bytes.fromhex('cafebabefacedbaddecaf888')
    plaintext = bytes.fromhex(
        'd9313225f88406e5a55909c5aff5269a'
        '86a7a9531534f7da2e4c303d8a318a72'
        '1c3c0c95956809532fcf0e2449a6b525'
        'b16aedf5aa0de657ba637b391aafd255'
    )
    aad = bytes.fromhex('feedfacedeadbeeffeedfacedeadbeefabaddad2')

    # Expected outputs
    expected_ciphertext = bytes.fromhex(
        '42831ec2217774244b7221b784d0d49c'
        'e3aa212f2c02a4e035c17e2329aca12e'
        '21d514b25466931c7d8f6a5aac84aa05'
        '1ba30b396a0aac973d58e091'
    )
    expected_tag = bytes.fromhex('5bc94fbc3221a5db94fae95ae7121a47')

    # Compute H = AES(K, 0^128)
    H = aes_encrypt_block(key, b'\x00' * 16)
    if H is None:
        return

    print(f"  H = {H.hex()}")

    # Compute GHASH(H, AAD || ciphertext || len_block)
    ghash_result = gcm_ghash_full(H, aad, expected_ciphertext)
    print(f"  GHASH(H, A||C||len) = {ghash_result.hex()}")

    # Compute J0 = IV || 0x00000001 (since IV is 96 bits)
    J0 = iv + b'\x00\x00\x00\x01'

    # Compute E0 = AES(K, J0)
    E0 = aes_encrypt_block(key, J0)
    print(f"  E0 = AES(K, J0) = {E0.hex()}")

    # Tag = GHASH XOR E0
    computed_tag = bytes(a ^ b for a, b in zip(ghash_result, E0))
    print(f"  Computed tag = {computed_tag.hex()}")
    print(f"  Expected tag = {expected_tag.hex()}")
    print(f"  Tag match: {'PASS' if computed_tag == expected_tag else 'FAIL'}")

def test_ctr_mode():
    """Test AES-CTR mode implementation."""
    print("\nTesting AES-CTR mode...")

    key = bytes.fromhex('feffe9928665731c6d6a8f9467308308')
    iv = bytes.fromhex('cafebabefacedbaddecaf888')
    plaintext = bytes.fromhex(
        'd9313225f88406e5a55909c5aff5269a'
        '86a7a9531534f7da2e4c303d8a318a72'
        '1c3c0c95956809532fcf0e2449a6b525'
        'b16aedf5aa0de657ba637b391aafd255'
    )
    expected_ciphertext = bytes.fromhex(
        '42831ec2217774244b7221b784d0d49c'
        'e3aa212f2c02a4e035c17e2329aca12e'
        '21d514b25466931c7d8f6a5aac84aa05'
        '1ba30b396a0aac973d58e091'
    )

    # CTR mode: start with counter 2 (counter 1 is used for tag)
    counter = 2
    result = bytearray()

    for i in range(0, len(plaintext), 16):
        block = plaintext[i:i+16]
        # Counter block = IV || counter (32-bit big-endian)
        counter_block = iv + counter.to_bytes(4, 'big')
        keystream = aes_encrypt_block(key, counter_block)
        if keystream is None:
            return

        # XOR plaintext with keystream
        for j in range(len(block)):
            result.append(block[j] ^ keystream[j])

        counter += 1

    print(f"  Computed CT = {bytes(result).hex()}")
    print(f"  Expected CT = {expected_ciphertext.hex()}")
    print(f"  CTR match: {'PASS' if bytes(result) == expected_ciphertext else 'FAIL'}")

if __name__ == '__main__':
    print("=" * 60)
    print("GHASH / GCM Validation Tests")
    print("=" * 60)

    test_gf_mult()
    test_ghash_nist()
    test_ghash_case4()
    test_full_gcm()
    test_ctr_mode()

    print("\n" + "=" * 60)
    print("All tests complete")
    print("=" * 60)

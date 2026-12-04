#!/usr/bin/env python3 -u
"""BbDevMgr auth with real RSA+RC4 crypto.

Decoded from BbDevMgr.exe static analysis:
- Device sends AUTH_CHALLENGE with 2 TLV pairs:
  TLV[0] = device's RSA public key (PUBLICKEYBLOB format)
  TLV[1] = algorithm ID (should be CALG_RC4 = 0x6801)
- Host generates RSA-1024 key pair
- Host generates RC4 session key
- Host encrypts session key with device's public key (PKCS#1 v1.5)
- Host sends AUTH_RESPONSE with its public key + encrypted session key
- After auth, all messages encrypted with RC4

Wire format: Barry ChannelPacket [socket:u16LE][size:u16LE][opcode:u8][data...]
"""
import usb.core, usb.util, struct, sys, time, os

from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.backends import default_backend

EP_IN = 0x82; EP_OUT = 0x02

OPCODE_NAMES = {
    0x00: 'RESET_REPLY', 0x01: 'INFO_REQUEST', 0x02: 'INFO_REPLY',
    0x03: 'CH_OPEN_REQ', 0x04: 'CH_OPEN_ACK', 0x05: 'CH_OPEN_NAK',
    0x06: 'CH_OPEN_READY', 0x07: 'CH_TERM_REQ', 0x08: 'CH_TERM_ACK',
    0x09: 'CH_TERM_NAK', 0x0A: 'AUTH_CHALLENGE', 0x0B: 'AUTH_RESPONSE',
    0x0C: 'AUTH_SUCCESS', 0x0D: 'AUTH_FAILURE', 0x0E: 'QOS_REQ',
    0x0F: 'QOS_REPLY', 0x10: 'DEV_FAILURE',
    0x11: 'AUTH_RESP_NO_UI', 0x12: 'QUERY_INFO_REQ', 0x13: 'QUERY_INFO_REPLY',
    0x14: 'LARGE_MSG', 0x15: 'AUTH_CHALLENGE2', 0x16: 'TERM_ALL',
    0x17: 'INFO_EXT_REQ', 0x18: 'INFO_EXT_REPLY',
    0x1C: 'AUTH_RESPONSE2', 0x1D: 'AUTH_FAILURE2',
}

CALG_RC4 = 0x6801

def pkt(sock, data):
    return struct.pack('<HH', sock, 4 + len(data)) + data

def parse_pkt(raw):
    if len(raw) < 4:
        return -1, -1, -1, b''
    sock, size = struct.unpack_from('<HH', raw, 0)
    op = raw[4] if len(raw) >= 5 else -1
    data = raw[5:] if len(raw) > 5 else b''
    return sock, size, op, data


# --- Windows PUBLICKEYBLOB format ---
# BLOBHEADER (8 bytes): bType(1) bVersion(1) reserved(2) aiKeyAlg(4)
# RSAPUBKEY (12 bytes): magic(4) bitlen(4) pubexp(4)
# modulus (bitlen/8 bytes, little-endian)

def parse_publickeyblob(blob):
    """Parse a Windows PUBLICKEYBLOB into (modulus_int, exponent_int)."""
    if len(blob) < 20:
        raise ValueError('Blob too short: %d bytes' % len(blob))
    bType, bVersion, reserved, aiKeyAlg = struct.unpack_from('<BBHI', blob, 0)
    magic, bitlen, pubexp = struct.unpack_from('<4sII', blob, 8)
    print('  PUBLICKEYBLOB: type=%d ver=%d alg=0x%04X magic=%s bits=%d exp=%d' %
          (bType, bVersion, aiKeyAlg, magic, bitlen, pubexp))
    mod_len = bitlen // 8
    if len(blob) < 20 + mod_len:
        raise ValueError('Blob too short for modulus: need %d, have %d' % (20 + mod_len, len(blob)))
    mod_bytes = blob[20:20+mod_len]
    # Windows stores modulus little-endian
    modulus = int.from_bytes(mod_bytes, 'little')
    return modulus, pubexp, bitlen

def build_publickeyblob(modulus_int, exponent, bitlen=1024):
    """Build a Windows PUBLICKEYBLOB from modulus and exponent."""
    mod_len = bitlen // 8
    mod_bytes = modulus_int.to_bytes(mod_len, 'little')
    blob = struct.pack('<BBHI', 0x06, 0x02, 0, 0x0000A400)  # PUBLICKEYBLOB, RSA_KEYX
    blob += struct.pack('<4sII', b'RSA1', bitlen, exponent)
    blob += mod_bytes
    return blob


def parse_tlv(data):
    """Parse BbDevMgr TLV pairs from challenge data.

    TLV format (guessed from code): [type:u16LE][length:u16LE][value:length bytes]
    """
    pairs = []
    offset = 0
    while offset + 4 <= len(data):
        tlv_type, tlv_len = struct.unpack_from('<HH', data, offset)
        offset += 4
        if offset + tlv_len > len(data):
            print('  TLV truncated: type=0x%04X len=%d but only %d bytes left' %
                  (tlv_type, tlv_len, len(data) - offset))
            break
        value = data[offset:offset+tlv_len]
        pairs.append((tlv_type, value))
        offset += tlv_len
        print('  TLV: type=0x%04X len=%d' % (tlv_type, tlv_len))
    return pairs

def build_tlv(pairs):
    """Build TLV data from list of (type, value) pairs."""
    result = b''
    for tlv_type, value in pairs:
        result += struct.pack('<HH', tlv_type, len(value)) + value
    return result


class BbDevMgrAuth:
    def __init__(self):
        self.dev = None
        self.host_key = None
        self.session_key = None
        self.rc4_enc = None
        self.rc4_dec = None

    def connect(self):
        d = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
        if not d:
            print('No device at 0FCA:8004')
            sys.exit(1)
        for iface in range(3):
            try:
                if d.is_kernel_driver_active(iface):
                    d.detach_kernel_driver(iface)
            except: pass
        try: d.set_configuration()
        except: pass
        usb.util.claim_interface(d, 0)
        self.dev = d
        print('Connected: bus=%d addr=%d' % (d.bus, d.address))

    def tx(self, data, label=''):
        payload = data[4:] if len(data) > 4 else data
        op = payload[0] if payload else -1
        name = OPCODE_NAMES.get(op, '0x%02X' % op)
        self.dev.write(EP_OUT, data, timeout=3000)
        print('TX[%s] %s %s (%d)' % (label, name, data[:60].hex(), len(data)), flush=True)

    def rx(self, label='', timeout=5000):
        try:
            r = bytes(self.dev.read(EP_IN, 0x10000, timeout=timeout))
            sock, size, op, data = parse_pkt(r)
            name = OPCODE_NAMES.get(op, '0x%02X' % op)
            print('RX[%s] sock=%d %s size=%d (%d bytes)' %
                  (label, sock, name, size, len(r)), flush=True)
            if len(r) <= 128:
                print('  hex: %s' % r.hex(), flush=True)
            else:
                print('  hex: %s... (%d total)' % (r[:64].hex(), len(r)), flush=True)
            return r
        except Exception as e:
            print('RX[%s] %s' % (label, e), flush=True)
            return None

    def drain(self, label='', timeout=1000, n=5):
        res = []
        for i in range(n):
            r = self.rx('%s-%d' % (label, i), timeout)
            if r is None: break
            res.append(r)
        return res

    def generate_host_keypair(self):
        """Generate RSA-1024 key pair for this session."""
        self.host_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=1024,
            backend=default_backend()
        )
        pub = self.host_key.public_key()
        pub_numbers = pub.public_numbers()
        print('Host RSA-1024 key generated (e=%d)' % pub_numbers.e)
        return self.host_key

    def get_host_publickeyblob(self):
        """Export host public key as Windows PUBLICKEYBLOB."""
        pub = self.host_key.public_key().public_numbers()
        return build_publickeyblob(pub.n, pub.e, 1024)

    def handle_auth_challenge(self, challenge_data):
        """Process AUTH_CHALLENGE and build AUTH_RESPONSE.

        Returns the response payload bytes, or None on failure.
        """
        print('\n=== Processing AUTH_CHALLENGE (%d bytes) ===' % len(challenge_data))
        print('  raw: %s' % challenge_data.hex())

        # Parse TLVs
        tlvs = parse_tlv(challenge_data)
        if len(tlvs) < 2:
            print('Expected 2 TLVs, got %d' % len(tlvs))
            # Try alternate TLV formats
            print('Trying u8 TLV format...')
            tlvs = self.parse_tlv_u8(challenge_data)

        if len(tlvs) < 2:
            print('Cannot parse TLVs from challenge')
            print('Dumping raw for analysis:')
            for i in range(0, min(len(challenge_data), 256), 16):
                chunk = challenge_data[i:i+16]
                h = ' '.join('%02x' % b for b in chunk)
                a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
                print('  %04x: %-48s %s' % (i, h, a))
            return None

        # TLV[0] = device public key (PUBLICKEYBLOB)
        # TLV[1] = algorithm ID
        dev_key_blob = tlvs[0][1]
        algo_data = tlvs[1][1]

        try:
            dev_mod, dev_exp, dev_bits = parse_publickeyblob(dev_key_blob)
        except ValueError as e:
            print('Failed to parse device key: %s' % e)
            return None

        # Check algorithm ID
        if len(algo_data) >= 2:
            algo_id = struct.unpack_from('<H', algo_data, 0)[0]
            print('  Algorithm ID: 0x%04X (expected 0x%04X=CALG_RC4)' % (algo_id, CALG_RC4))

        # Generate host key pair
        self.generate_host_keypair()
        host_blob = self.get_host_publickeyblob()

        # Generate RC4 session key (16 bytes = 128-bit RC4)
        self.session_key = os.urandom(16)
        print('  Session key: %s' % self.session_key.hex())

        # Encrypt session key with device's public key (PKCS#1 v1.5)
        from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers
        dev_pub_numbers = RSAPublicNumbers(dev_exp, dev_mod)
        dev_pub_key = dev_pub_numbers.public_key(default_backend())

        encrypted_session_key = dev_pub_key.encrypt(
            self.session_key,
            asym_padding.PKCS1v15()
        )
        # Windows expects little-endian encrypted data
        encrypted_session_key_le = encrypted_session_key[::-1]

        print('  Encrypted session key: %d bytes' % len(encrypted_session_key_le))

        # Build response TLVs
        # TLV[0] = host's public key blob
        # TLV[1] = encrypted session key
        # (this is a guess — the exact format needs wire capture to confirm)
        response_data = build_tlv([
            (0x0001, host_blob),
            (0x0002, encrypted_session_key_le),
        ])

        return response_data

    def parse_tlv_u8(self, data):
        """Try alternate TLV format with u8 type and u8/u16 length."""
        pairs = []
        offset = 0
        # Try [type:u8][len:u16LE][value]
        while offset + 3 <= len(data):
            tlv_type = data[offset]
            tlv_len = struct.unpack_from('<H', data, offset + 1)[0]
            offset += 3
            if tlv_len > len(data) - offset:
                break
            pairs.append((tlv_type, data[offset:offset+tlv_len]))
            offset += tlv_len
            print('  TLV(u8): type=0x%02X len=%d' % (tlv_type, tlv_len))
        if len(pairs) >= 2:
            return pairs

        # Try [len:u16LE][value] with no type
        pairs = []
        offset = 0
        while offset + 2 <= len(data):
            tlv_len = struct.unpack_from('<H', data, offset)[0]
            offset += 2
            if tlv_len > len(data) - offset or tlv_len == 0:
                break
            pairs.append((0, data[offset:offset+tlv_len]))
            offset += tlv_len
            print('  TLV(len-only): len=%d' % tlv_len)
        return pairs

    def setup_rc4(self):
        """Set up RC4 stream ciphers for send/receive."""
        enc_cipher = Cipher(algorithms.ARC4(self.session_key), mode=None, backend=default_backend())
        dec_cipher = Cipher(algorithms.ARC4(self.session_key), mode=None, backend=default_backend())
        self.rc4_enc = enc_cipher.encryptor()
        self.rc4_dec = dec_cipher.decryptor()

    def run(self):
        self.connect()

        # Step 1: INFO_REQUEST
        print('\n=== Step 1: INFO_REQUEST ===')
        self.tx(pkt(0, bytes([0x01])), 'info')
        r = self.rx('info')
        if not r or (len(r) > 4 and r[4] != 0x02):
            print('No INFO_REPLY, trying to continue anyway...')

        # Step 2: QUERY_INFO_REQUEST
        print('\n=== Step 2: QUERY_INFO_REQUEST ===')
        self.tx(pkt(0, bytes([0x12])), 'qinfo')
        self.rx('qinfo')

        # Step 3: CHANNEL_OPEN_REQUEST
        print('\n=== Step 3: CHANNEL_OPEN_REQUEST ===')
        self.tx(pkt(0, bytes([0x03])), 'open')

        # Read responses until AUTH_CHALLENGE or timeout
        challenge_data = None
        for i in range(10):
            r = self.rx('post_open_%d' % i, 5000)
            if r is None:
                break
            sock, size, op, data = parse_pkt(r)

            if op == 0x0A:  # AUTH_CHALLENGE
                challenge_data = data
                break
            elif op == 0x15:  # AUTH_CHALLENGE2
                challenge_data = data
                break
            elif op == 0x06:  # CHANNEL_OPEN_READY (no auth!)
                print('\n*** CHANNEL OPEN WITHOUT AUTH! ***')
                self.send_nvs_command()
                return
            elif op == 0x0D:  # AUTH_FAILURE
                print('\n*** AUTH_FAILURE (premature) ***')
                return
            elif op == 0x05:  # CHANNEL_OPEN_NAK
                print('\n*** CHANNEL OPEN REFUSED ***')
                return

        if challenge_data is None:
            print('\nNo AUTH_CHALLENGE received')
            return

        # Step 4: Handle AUTH_CHALLENGE
        print('\n=== Step 4: AUTH_CHALLENGE received ===')
        response_data = self.handle_auth_challenge(challenge_data)
        if response_data is None:
            print('Failed to build auth response')
            return

        # Step 5: Send AUTH_RESPONSE
        print('\n=== Step 5: AUTH_RESPONSE ===')
        self.tx(pkt(0, bytes([0x0B]) + response_data), 'auth_resp')

        # Read AUTH_SUCCESS or AUTH_FAILURE
        for i in range(5):
            r = self.rx('auth_result_%d' % i, 10000)
            if r is None:
                break
            sock, size, op, data = parse_pkt(r)

            if op == 0x0C:  # AUTH_SUCCESS
                print('\n*** AUTH_SUCCESS!! ***')
                self.setup_rc4()
                self.send_nvs_command()
                return
            elif op == 0x0D:  # AUTH_FAILURE
                print('\n*** AUTH_FAILURE — crypto mismatch ***')
                print('  Response data may need format adjustment')
                return

        print('\nNo auth result received')

    def send_nvs_command(self):
        """After auth, try to access NVS via the BbDevMgr channel."""
        print('\n=== Attempting NvStoreDump (0x92) ===')
        # On the authenticated channel, NvStoreDump should work
        # The command format on the channel layer may differ from JL
        # Try raw 0x92 first
        cmd_data = bytes([0x92])
        if self.rc4_enc:
            cmd_data = self.rc4_enc.update(cmd_data)
            print('Encrypted command: %s' % cmd_data.hex())
        self.tx(pkt(0, cmd_data), 'nvs')
        for i in range(5):
            r = self.rx('nvs_%d' % i, 5000)
            if r is None:
                break
            if self.rc4_dec and len(r) > 4:
                decrypted = self.rc4_dec.update(r[4:])
                print('  Decrypted: %s' % decrypted.hex())

    def close(self):
        if self.dev:
            try: usb.util.release_interface(self.dev, 0)
            except: pass


def main():
    auth = BbDevMgrAuth()
    try:
        auth.run()
    finally:
        auth.close()

if __name__ == '__main__':
    main()

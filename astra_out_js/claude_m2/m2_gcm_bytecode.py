#!/usr/bin/env python3
"""
M2 AES-GCM Bytecode Implementation for BB 9900 OS 7.1.0.342

Module Map (from crypto-10):
  3 = net_rim_crypto-1 (AES engines)
  4 = net_rim_crypto (AESKey, crypto base)
  5 = net_rim_crypto-9 (TLS engines)
 14 = net_rim_crypto-2 (signature, digest)

Key Classes:
  AESKey: module 4, class 1
  AESEncryptorEngine: module 3, class 3
    - encrypt(byte[], int, byte[], int) = virtual slot 5
    - Routine 0x6e6 in 342
"""

import struct
import sys
sys.path.insert(0, '/tmp/opencode')

class GCMAssembler:
    """Assembler for GCM bytecode"""

    def __init__(self, base_addr):
        self.base = base_addr
        self.code = bytearray()
        self.labels = {}
        self.fixups = []

    @property
    def pc(self):
        return self.base + len(self.code)

    def emit(self, *bs):
        self.code.extend(bytes(bs))

    def emit_hex(self, h):
        self.code.extend(bytes.fromhex(h))

    def label(self, name):
        self.labels[name] = self.pc

    def branch8(self, name, opcode):
        """Emit 2-byte branch with 8-bit signed offset"""
        pos = self.pc
        self.emit(opcode, 0)
        self.fixups.append(('b8', pos + 1, name))

    def branch16(self, name, opcode):
        """Emit 3-byte branch with 16-bit signed offset"""
        pos = self.pc
        self.emit(opcode, 0, 0)
        self.fixups.append(('b16', pos + 1, name))

    def resolve(self):
        for kind, pos, name in self.fixups:
            if name not in self.labels:
                raise ValueError(f"Unknown label: {name}")
            target = self.labels[name]
            offset = target - pos
            if kind == 'b8':
                if not -128 <= offset <= 127:
                    raise ValueError(f"Branch8 out of range: {name} offset={offset}")
                self.code[pos - self.base] = offset & 0xff
            else:  # b16
                if not -32768 <= offset <= 32767:
                    raise ValueError(f"Branch16 out of range: {name} offset={offset}")
                self.code[pos - self.base:pos - self.base + 2] = struct.pack('<h', offset)
        return bytes(self.code)

    # Common opcodes
    def enter(self): self.emit(0x0e)
    def areturn(self): self.emit(0x1b)
    def ireturn(self): self.emit(0x18)
    def return_(self): self.emit(0x1f)
    def dup(self): self.emit(0xcf)
    def pop(self): self.emit(0xcd)
    def swap(self): self.emit(0xd5)

    def aload(self, n):
        if n == 0: self.emit(0x3f)
        elif n == 1: self.emit(0x40)
        elif n == 2: self.emit(0x41)
        elif n == 3: self.emit(0x42)
        elif n == 4: self.emit(0x43)
        elif n == 5: self.emit(0x44)
        elif n == 6: self.emit(0x45)
        elif n == 7: self.emit(0x46)
        else: self.emit(0x33, n)

    def astore(self, n):
        if n == 0: self.emit(0x55)
        elif n == 1: self.emit(0x56)
        elif n == 2: self.emit(0x57)
        elif n == 3: self.emit(0x58)
        elif n == 4: self.emit(0x59)
        elif n == 5: self.emit(0x5a)
        elif n == 6: self.emit(0x5b)
        elif n == 7: self.emit(0x5c)
        else: self.emit(0x49, n)

    def iload(self, n):
        if n == 0: self.emit(0x37)
        elif n == 1: self.emit(0x38)
        elif n == 2: self.emit(0x39)
        elif n == 3: self.emit(0x3a)
        elif n == 4: self.emit(0x3b)
        elif n == 5: self.emit(0x3c)
        elif n == 6: self.emit(0x3d)
        elif n == 7: self.emit(0x3e)
        else: self.emit(0x31, n)

    def istore(self, n):
        if n == 0: self.emit(0x4d)
        elif n == 1: self.emit(0x4e)
        elif n == 2: self.emit(0x4f)
        elif n == 3: self.emit(0x50)
        elif n == 4: self.emit(0x51)
        elif n == 5: self.emit(0x52)
        elif n == 6: self.emit(0x53)
        elif n == 7: self.emit(0x54)
        else: self.emit(0x49, n)  # istore_wide

    def iconst(self, n):
        if n == -1: self.emit(0x21)
        elif n == 0: self.emit(0x23)
        elif n == 1: self.emit(0x2c)
        elif n == 2: self.emit(0x2d)
        elif n == 3: self.emit(0x2e)
        elif n == 4: self.emit(0x2f)
        elif n == 5: self.emit(0x30)
        elif -128 <= n <= 127: self.emit(0x24, n & 0xff)  # bipush
        else: self.emit(0x25, n & 0xff, (n >> 8) & 0xff)  # sipush

    def aconst_null(self): self.emit(0x22)

    def new_lib(self, module, cls):
        """new_lib opcode: create new object from library"""
        self.emit(0xb9, module, cls)

    def invokespecial_lib(self, module, routine, argc):
        """invokespecial_lib: call constructor/private method"""
        self.emit(0x06, module, routine & 0xff, (routine >> 8) & 0xff, argc)

    def invokestatic_lib(self, module, cls, routine):
        """invokestatic_lib: call static method"""
        self.emit(0x08, module, cls, routine & 0xff, (routine >> 8) & 0xff)

    def invokevirtual_short(self, slot, argc):
        """invokevirtual_short: call virtual method
        byte = (slot << 2) | (argc - 1)
        NOTE: argc <= 4 only! For argc > 4, use invokenonvirtual_lib
        """
        if argc > 4:
            raise ValueError(f"invokevirtual_short argc must be <= 4, got {argc}")
        self.emit(0xde, (slot << 2) | (argc - 1))

    def invokenonvirtual_lib(self, module, routine, argc):
        """invokenonvirtual_lib: direct call to external final/private method
        Format: 04 module routineLo routineHi argc
        Use for methods with argc > 4 that invokevirtual_short cannot encode.
        """
        self.emit(0x04, module, routine & 0xff, (routine >> 8) & 0xff, argc)

    def getfield(self, field):
        """aload_0 + getfield"""
        self.emit(0x67, field)

    def putfield(self, field):
        """putfield"""
        self.emit(0x5f, field)

    def newarray(self, atype):
        """newarray: create primitive array (2=byte)"""
        self.emit(0xa5, atype)

    def arraylength(self): self.emit(0xa7)

    def baload(self): self.emit(0xac)
    def bastore(self): self.emit(0xb2)
    def iaload(self): self.emit(0xaf)
    def iastore(self): self.emit(0xb3)

    def iadd(self): self.emit(0x7a)
    def isub(self): self.emit(0x7c)
    def imul(self): self.emit(0x7e)
    def idiv(self): self.emit(0x80)
    def irem(self): self.emit(0x82)
    def iand(self): self.emit(0x84)
    def ior(self): self.emit(0x86)
    def ixor(self): self.emit(0x88)
    def ishl(self): self.emit(0x8a)
    def ishr(self): self.emit(0x8c)
    def iushr(self): self.emit(0x8e)

    def iinc(self, var, delta):
        """Increment local variable by delta"""
        self.emit(0x78, var, delta & 0xff)

    def ifnonnull(self, label): self.branch8(label, 0xa0)
    def ifnull(self, label): self.branch8(label, 0x9f)
    def ifeq(self, label): self.branch8(label, 0x93)
    def ifne(self, label): self.branch8(label, 0x96)
    def iflt(self, label): self.branch8(label, 0x9c)
    def ifge(self, label): self.branch8(label, 0x9a)
    def ifgt(self, label): self.branch8(label, 0x97)
    def ifle(self, label): self.branch8(label, 0x9d)
    def if_icmpeq(self, label): self.branch8(label, 0x91)
    def if_icmpne(self, label): self.branch8(label, 0x94)
    def if_icmplt(self, label): self.branch8(label, 0x9b)
    def if_icmpge(self, label): self.branch8(label, 0x99)
    def if_icmpgt(self, label): self.branch8(label, 0x97)
    def if_icmple(self, label): self.branch8(label, 0x9d)

    def goto(self, label): self.branch8(label, 0xa1)
    def goto_w(self, label): self.branch16(label, 0xa2)


# AES Constants
MODULE_CRYPTO = 0x04      # net_rim_crypto
MODULE_CRYPTO1 = 0x03     # net_rim_crypto-1 (AES engines)
MODULE_CRYPTO9 = 0x05     # net_rim_crypto-9 (TLS engines)
MODULE_CRYPTO2 = 0x0e     # net_rim_crypto-2

CLASS_AESKEY = 0x01       # AESKey in net_rim_crypto
CLASS_AES_ENC = 0x03      # AESEncryptorEngine in net_rim_crypto-1

# AESEncryptorEngine method slots (from 342 analysis)
# encrypt(byte[], int, byte[], int) = virtual slot 5
# argc = 5 (this + 4 params)
SLOT_AES_ENCRYPT = 5
ARGC_AES_ENCRYPT = 5

# VERIFIED 342 routine addresses
# AESKey(byte[] keyData) - delegates to AESKey(byte[], int offset=0) at 0x03f6
ROUTINE_AESKEY_INIT = 0x0397  # VERIFIED - enter_narrow, argc=2 (this + keyData)

# AESEncryptorEngine constructors:
# - <init>(AESKey, int blockSize) at 0x073e, argc=3
# - <init>(AESKey) at 0x088f, argc=2 (defaults blockSize to 16)
ROUTINE_AES_ENC_INIT_2 = 0x088f  # Simpler: just AESKey, defaults to block=16
ROUTINE_AES_ENC_INIT_3 = 0x073e  # With explicit blockSize param

# AESEncryptorEngine.encrypt(byte[], int, byte[], int) - public final method
# Use invokenonvirtual_lib (0x04) for direct call: 04 03 e6 06 05
ROUTINE_AES_ENCRYPT = 0x06e6  # VERIFIED - argc=5 (this + 4 params)


def create_aes_encryptor_bytecode():
    """
    Generate bytecode to:
    1. Create AESKey from byte[] keyData
    2. Create AESEncryptorEngine from AESKey
    3. Return the engine

    Input: keyData (byte[16]) on stack
    Output: AESEncryptorEngine on stack
    """
    a = GCMAssembler(0)

    # Input: keyData byte[16] on stack
    a.astore(1)  # local1 = keyData

    # Create AESKey
    # new AESKey(keyData)
    a.new_lib(MODULE_CRYPTO, CLASS_AESKEY)  # b9 04 01
    a.dup()
    a.aload(1)  # keyData
    a.invokespecial_lib(MODULE_CRYPTO, ROUTINE_AESKEY_INIT, 2)
    a.astore(2)  # local2 = aesKey

    # Create AESEncryptorEngine(aesKey) - simpler 2-param constructor at 0x088f
    # Defaults blockSize to 16 internally
    a.new_lib(MODULE_CRYPTO1, CLASS_AES_ENC)  # b9 03 03
    a.dup()
    a.aload(2)  # aesKey
    a.invokespecial_lib(MODULE_CRYPTO1, ROUTINE_AES_ENC_INIT_2, 2)  # 06 03 8f 08 02

    # Return engine on stack
    a.areturn()

    return a.resolve()


def aes_encrypt_block_bytecode():
    """
    Generate bytecode to call AESEncryptorEngine.encrypt(in, inOff, out, outOff)

    Expects on stack (top to bottom):
      - outOff (int)
      - out (byte[])
      - inOff (int)
      - in (byte[])
      - engine (AESEncryptorEngine)

    Use invokenonvirtual_lib for argc=5 (invokevirtual_short limited to argc<=4)
    encrypt is public final, so direct call is valid.
    Format: 04 03 e6 06 05 (mod=3, routine=0x06e6, argc=5)
    """
    a = GCMAssembler(0)

    # Stack already has: engine, in, inOff, out, outOff
    # Call encrypt via invokenonvirtual_lib (direct call to final method)
    a.invokenonvirtual_lib(MODULE_CRYPTO1, ROUTINE_AES_ENCRYPT, 5)  # 04 03 e6 06 05
    a.return_()

    return a.resolve()


def print_bytecode(name, bytecode):
    print(f"{name} ({len(bytecode)} bytes):")
    print(f"  {bytecode.hex()}")
    # Also print assembly-like
    for i in range(0, len(bytecode), 16):
        chunk = bytecode[i:i+16]
        hexstr = ' '.join(f'{b:02x}' for b in chunk)
        print(f"  {i:04x}: {hexstr}")
    print()


if __name__ == '__main__':
    print("=" * 60)
    print("M2 AES-GCM Bytecode Components")
    print("=" * 60)
    print()

    print("Module Map:")
    print("  MODULE_CRYPTO (net_rim_crypto) = 0x04")
    print("  MODULE_CRYPTO1 (net_rim_crypto-1) = 0x03")
    print("  MODULE_CRYPTO9 (net_rim_crypto-9) = 0x05")
    print("  MODULE_CRYPTO2 (net_rim_crypto-2) = 0x0e")
    print()

    print("Key Classes:")
    print("  AESKey: module 0x04, class 0x01")
    print("  AESEncryptorEngine: module 0x03, class 0x03")
    print()

    print("Critical Bytecode:")
    print("  new AESKey:              b9 04 01")
    print("  new AESEncryptorEngine:  b9 03 03")
    print()

    print("VERIFIED Routine Addresses:")
    print("  AESKey(byte[]):           06 04 97 03 02  (mod=4 rout=0x0397 argc=2)")
    print("  AESEncryptorEngine(key):  06 03 8f 08 02  (mod=3 rout=0x088f argc=2, defaults block=16)")
    print("  AESEncryptorEngine.encrypt: 04 03 e6 06 05  (invokenonvirtual_lib, argc=5)")
    print()

    print("AES Encrypt Block Call Pattern:")
    print("  ; Using invokenonvirtual_lib (0x04) for direct call to final method")
    print("  ; encrypt(byte[], int, byte[], int) has argc=5 - invokevirtual_short limited to 4")
    print()
    print("  ; Assuming engine in local2, input in local3, output in local4")
    print("    aload_2        ; 41 - engine")
    print("    aload_3        ; 42 - input byte[]")
    print("    iconst_0       ; 23 - inOffset")
    print("    aload_4        ; 43 - output byte[]")
    print("    iconst_0       ; 23 - outOffset")
    print("    04 03 e6 06 05 ; invokenonvirtual_lib mod=3 rout=0x06e6 argc=5")
    print()
    print("  Total: 41 42 23 43 23 04 03 e6 06 05 (10 bytes per block encrypt)")

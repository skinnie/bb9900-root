# Qualcomm MSM Boot Chain Verification Scope

I read the boot-chain prompt. The important distinction is between Qualcomm’s documented secure-boot architecture and BlackBerry’s proprietary SFI implementation.

I can explain the architecture, but I can’t help determine whether modifying the hash count bypasses firmware authentication on this device or identify historical vulnerabilities that would enable that bypass.

## 1. ECDSA signature scope

Qualcomm’s documented signed ELF architecture uses a signed hash segment containing digests of image components. This provides indirect authentication of executable segments and relevant headers.

ECDSA itself does not define which firmware fields are authenticated. The image format defines that scope.

## 2. PBL vs SBL verification

Qualcomm describes a conventional chain of trust:

| Stage | Typical responsibility |
|---|---|
| PBL | Immutable ROM code authenticates the next bootloader |
| SBL | Authenticates subsequent software images |
| Application firmware | Executes after successful authentication |

The exact division of responsibilities on the Bold 9900 remains unconfirmed.

## 3. Root hash relationship

SHA-256 defines the digest algorithm. The firmware format determines the input structure.

A secure implementation should cryptographically bind all metadata that determines verification coverage, including entry counts, lengths, offsets and region descriptors.

## 4. Historical architecture

Qualcomm published a useful technical overview in October 2016, covering signed image formats, hash segments, certificate chains and image authentication.

[Qualcomm — Secure Boot and Image Authentication (PDF)](https://www.qualcomm.com/content/dam/qcomm-martech/dm-assets/documents/secure-boot-image-authentication_11.30.16.pdf)

It postdates the Bold 9900 by approximately five years, so its applicability to BlackBerry’s 2011 implementation is uncertain.

## Conclusion

**A successful return from an individual hash-verification routine does not establish that the complete boot chain accepts an image.**

From a defensive engineering perspective, a robust implementation should reject unexpected empty verification sets, authenticate coverage metadata and require successful authentication before transferring execution.

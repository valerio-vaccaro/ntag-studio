---
title: Capabilities by tag type
nav_order: 4
has_children: true
---

# Capabilities by tag type

✓ available, – not available or not supported by the chip.

- **NTAG 21x**: [NTAG213, NTAG215 and NTAG216](ntag21x.md).
- **MIFARE Classic**: [Mini, 1K and 4K](mifare-classic.md).
- **MIFARE DESFire**: [EV1, EV2 and EV3](mifare-desfire.md).
- **NTAG424 DNA**: [TagTamper included](ntag424-dna.md).
- **Ultralight**: [MIFARE Ultralight, NTAG210 and NTAG212](others.md).
- **Others**: [MIFARE DESFire Light, NTAG413 DNA and other ISO14443A](others.md).

## Reading

| Capability | NTAG 21x | MIFARE Classic | MIFARE DESFire | NTAG424 DNA | Ultralight | Others |
| --- | :-: | :-: | :-: | :-: | :-: | :-: |
| Type, UID, ATQA and SAK | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Chip version | – | – | ✓ | ✓ | ✓ ¹ | ✓ ¹ |
| NXP originality signature | ✓ | – | – | ✓ | – | – |
| NDEF message (URL, text) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ ⁴ |
| Memory dump | ✓ | ✓ ² | NDEF only | NDEF only | ✓ | – |
| Protection and access rights | ✓ | ✓ | ✓ | ✓ | – | – |
| Read counter | ✓ | – | – | ✓ ³ | – | – |
| Cryptographic URL check | – | – | – | ✓ | – | – |

¹ If the tag answers the command. ² Only sectors whose keys are known. ³ When the
URL contains it. ⁴ If public, on ISO14443-4 tags.

## Configuration

| Capability | NTAG 21x | MIFARE Classic | MIFARE DESFire | NTAG424 DNA | Ultralight | Others |
| --- | :-: | :-: | :-: | :-: | :-: | :-: |
| Write a URL | ✓ | ✓ | ✓ | ✓ | – | – |
| UID and counter in the URL | ✓ | – | – | ✓ | – | – |
| Encrypted UID and counter | – | – | – | ✓ | – | – |
| CMAC signature in the URL | – | – | – | ✓ | – | – |
| Write protection | 32-bit password | 48-bit keys | AES-128 | AES-128 | – | – |
| Read protection | ✓ | – | – | – | – | – |
| Change keys | ✓ | ✓ | ✓ | ✓ | – | – |
| Write a single block | – | ✓ | – | – | – | – |
| Permanent read-only | ✓ | – | – | – | – | – |
| Factory reset | ✓ | ✓ | ✓ | ✓ | – | – |

## Space for the URL

| Tag | Bytes for the NDEF message |
| --- | --: |
| NTAG213 | 144 |
| NTAG215 | 496 |
| NTAG216 | 872 |
| MIFARE Classic Mini | 192 |
| MIFARE Classic 1K | 720 |
| MIFARE Classic 4K | 3360 |
| MIFARE DESFire | 1024 |
| NTAG424 DNA | 256 |

The figure includes a few header bytes. Common prefixes, such as `https://www.`,
take up a single byte.

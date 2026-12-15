---
title: NTAG213, NTAG215 and NTAG216
parent: Capabilities by tag type
nav_order: 1
---

# NTAG213, NTAG215 and NTAG216

The three chips have the same features and differ only in memory size.

| | NTAG213 | NTAG215 | NTAG216 |
| --- | --: | --: | --: |
| 4-byte pages | 45 | 135 | 231 |
| User memory (bytes) | 144 | 504 | 888 |
| NDEF space (bytes) | 144 | 496 | 872 |

## Reading

![Reading an NTAG215](../images/ntag-read.png)

- UID and **NXP originality signature**, verified offline.
- NDEF message.
- Configuration: mirror, counter, protection, allowed attempts, modulation and
  permanent locks.
- Every memory page, with the parts inserted by the chip highlighted. Pages that
  cannot be read without the password are marked as such.

![Memory of an NTAG215](../images/ntag-memory.png)

## Configuration

![Configuring an NTAG215](../images/ntag-configure.png)

The form describes the final state of the tag: whatever is not selected is turned
off, including a previous password.

### URL with mirror

The chip replaces the placeholder on every read. Only one per URL is allowed.

| Placeholder | Example |
| --- | --- |
| `{UID}` | `04A1B2C3D4E5F6` |
| `{CNT}` | `00002A` (hexadecimal) |
| `{UID}x{CNT}` | `04A1B2C3D4E5F6x00002A` |

### Password

- 32 bits, plus a 16-bit reply from the tag (PACK).
- It protects writing only, or reading as well. In the latter case phones cannot
  open the URL.
- It applies from the chosen page onwards.
- Wrong attempts can be limited, from 1 to 7. Once the limit is reached, the tag
  rejects every password forever.

### NFC counter

It increases by one on the first read after each power-up. It cannot be reset, not
even by a factory reset. It can be made readable only with the password: in that
case the URL shows zeros.

### Permanent options

- **Lock the configuration forever**: mirror, counter
  and protection can no longer be changed.
- **Make the data read-only forever**: the data
  can no longer be changed.

Both ask for an extra confirmation, because they cannot be undone.

## Factory reset

Erases the data and turns off mirror, counter and password. The counter value and
any permanent locks remain.

## Security

The UID in the URL identifies the tag but does not authenticate it: anyone can copy
a URL that has already been read. The password travels over the air in clear text.
If you need proof of authenticity, use [NTAG424 DNA](ntag424-dna.md).

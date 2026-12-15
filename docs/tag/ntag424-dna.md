---
title: NTAG424 DNA
parent: Capabilities by tag type
nav_order: 4
---

# NTAG424 DNA

On every read it generates a different URL, which a server can verify. The TagTamper
variant is also recognised, without the features of its opening sensor.

## Reading

![Checking the dynamic message](../images/dna-read.png)

- UID, chip version and **NXP originality signature**.
- NDEF message.
- Access rights of the three files: Capability Container, NDEF and proprietary.
- Version of the five keys. The keys themselves cannot be read.
- Position and keys of the dynamic data.

### Checking the message

Given the two keys chosen for the message, the app decrypts UID and counter and
checks the CMAC just as the server would. Empty fields stand for the factory key.

## Configuration

![Configuring an NTAG424 DNA](../images/dna-configure.png)

### Dynamic URL (SUN/SDM)

| Placeholder | Content | Characters |
| --- | --- | --: |
| `{PICC}` | UID and counter, encrypted | 32 |
| `{CMAC}` | Signature of UID and counter | 16 |
| `{UID}` | UID in clear text | 14 |
| `{CNT}` | Counter in clear text (hexadecimal) | 6 |

- Each placeholder can be used only once.
- `{PICC}` already contains UID and counter: it cannot be combined with `{UID}` and
  `{CNT}`.
- `{CMAC}` requires `{PICC}`, or `{UID}` and `{CNT}` together.

Recommended example:

```text
https://example.com/v?e={PICC}&c={CMAC}
```

You choose which key encrypts `{PICC}` and which one computes `{CMAC}`.

### What the server has to do

1. Decrypt `{PICC}` with AES-128-CBC and a zero IV. The result is the byte `C7`, the
   UID (7 bytes), the counter (3 bytes, least significant first) and 5 random bytes.
2. Compute the session key: the CMAC, with the key chosen for `{CMAC}`, of
   `3CC300010080`, UID and counter.
3. With that key, compute the CMAC of an empty message and keep the bytes at
   positions 1, 3, 5… 15, counting from 0.
4. Compare it with `{CMAC}` and reject counters that have already been seen.

### Write protection

**Write only with key 0** prevents others from
changing the URL. Reading remains free.

### AES keys

The chip has five 128-bit keys, all zeros from the factory. Until you change them,
anyone can forge messages. Changing any key requires key 0; keys 1 to 4 also
require their previous value.

> **Key 0 controls all the others.** If you lose it, the tag can no longer be
> configured.

## Factory reset

Erases the NDEF file, turns off dynamic messages and sets key 0 back to zeros. Keys
1 to 4 are restored one at a time in **Configure**, entering 32 zeros as the new key.

## Limits

Not supported: LRP mode, encrypted file data in the URL, enabling the random UID,
and tags whose NDEF file settings are controlled by a key other than key 0.

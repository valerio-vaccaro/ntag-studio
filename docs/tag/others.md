---
title: Other tags
parent: Capabilities by tag type
nav_order: 5
---

# Other tags

These tags can be read but not configured.

## MIFARE Ultralight, NTAG210 and NTAG212

Includes Ultralight EV1 and compatible type 2 tags.

- UID and chip version, if the tag reports it.
- NDEF message.
- Every page that can be read without a password.

## MIFARE DESFire Light, NTAG413 DNA and other ISO14443-4

- UID and type. DESFire Light, MIFARE Plus and NTAG413 DNA are recognised; the rest
  appear as “ISO14443-4 tag”. The other DESFire cards have
  [their own page](mifare-desfire.md).
- NDEF message, if the tag has a public one.
- Chip version, if the tag reports it.

## Not detected

The app does not look for tags other than ISO14443A, such as ISO14443B, FeliCa and
ISO15693.

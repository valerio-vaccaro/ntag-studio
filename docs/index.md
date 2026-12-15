---
title: Introduction
nav_order: 1
---

# NTAG Studio

Desktop app to read and program NFC tags with any reader supported by **libnfc**
(PN532, ACR122U, SCL3711…). It recognises the tag on the reader and shows only
the options that apply to it.

![Reading an NTAG215](images/ntag-read.png)

## Where to start

- [Installation](installation.md): requirements, crates.io and prebuilt binaries.
- [Usage](usage.md): reading, configuring, passwords and factory reset.
- [Capabilities by tag type](tag/index.md): what you can do with each tag.
- [Log](log.md): operation history, dumps and passwords.
- [Troubleshooting](troubleshooting.md): reader problems and interrupted operations.
- [Development](development.md): tests, images and releases.

## At a glance

| Tag | Reading | Configuration |
| --- | --- | --- |
| [NTAG213, NTAG215, NTAG216](tag/ntag21x.md) | Full | Full |
| [MIFARE Classic Mini, 1K, 4K](tag/mifare-classic.md) | With known keys | URL, keys, blocks |
| [MIFARE DESFire EV1, EV2, EV3](tag/mifare-desfire.md) | NDEF, applications, file list | URL, keys, format |
| [NTAG424 DNA](tag/ntag424-dna.md) | Full | Dynamic URL and keys |
| [MIFARE Ultralight, NTAG210/212](tag/others.md) | NDEF and memory | No |
| [Other ISO14443A](tag/others.md) | Type, UID, public NDEF | No |

> **Before using it on tags that matter.** MIFARE Classic, MIFARE DESFire and
> NTAG424 DNA support is tested only on simulated tags; the cryptography is also
> checked against published test vectors. Try it on a spare tag first.

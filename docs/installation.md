---
title: Installation
nav_order: 2
---

# Installation

**libnfc** 1.7.1 or later is required. Linux, macOS and
Windows are supported.

## From crates.io

Requires Rust 1.95 or later.

```sh
sudo apt install libnfc-dev pkg-config   # Debian and Ubuntu
brew install libnfc pkgconf              # macOS

cargo install ntag-studio
```

## Prebuilt binaries

The [releases](https://github.com/valerio-vaccaro/ntag-studio/releases) provide
archives for Linux and macOS (x86-64 and ARM64) and Windows (x86-64), each with its
SHA-256 checksum. On Linux and macOS they still need libnfc:

```sh
sudo apt install libnfc6   # Debian and Ubuntu
brew install libnfc        # macOS
```

On Windows, extract the whole archive and start `ntag-studio.exe`: `libnfc.dll` must
stay in the same folder. USB readers may need a different driver: see
[Troubleshooting](troubleshooting.md#windows).

## Without a reader

```sh
ntag-studio --sim
```

This adds a simulated tag for every configurable type: NTAG213, NTAG215, NTAG216,
MIFARE Classic 1K and 4K, MIFARE DESFire EV1, NTAG424 DNA. Simulated operations are never written to
the log on disk.

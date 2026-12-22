# NTAG Studio

Desktop app written in Rust (egui) to read and program NFC tags with any reader
supported by **libnfc** (PN532, ACR122U, SCL3711…). It recognises the tag on the
reader and shows only the options that apply to it.

![Reading an NTAG215](docs/images/ntag-read.png)

**[Full documentation](https://valerio-vaccaro.github.io/ntag-studio/)**

## Capabilities by tag type

**[NTAG213, NTAG215, NTAG216](https://valerio-vaccaro.github.io/ntag-studio/tag/ntag21x.html)**
- Reads NDEF, configuration, counter, memory and NXP signature.
- URL with UID and counter inserted by the chip.
- Password for writing or for reading too, permanent locks, factory reset.

**[MIFARE Classic Mini, 1K, 4K](https://valerio-vaccaro.github.io/ntag-studio/tag/mifare-classic.html)**
- Reads NDEF, keys, access rights and blocks, using known keys.
- URL, per-sector keys and access rights, single blocks, factory reset.

**[MIFARE DESFire EV1, EV2, EV3](https://valerio-vaccaro.github.io/ntag-studio/tag/mifare-desfire.html)**
- Reads NDEF, applications, files, access rights and free memory.
- URL with AES write protection, card master key, formatting.

**[NTAG424 DNA](https://valerio-vaccaro.github.io/ntag-studio/tag/ntag424-dna.html)**
- Reads NDEF, files, key versions and NXP signature.
- Dynamic URL with encrypted UID and counter and a CMAC, with built-in checking.
- AES key changes, write protection, factory reset.

**[Other tags](https://valerio-vaccaro.github.io/ntag-studio/tag/others.html)**
- MIFARE Ultralight, NTAG210/212: NDEF and memory.
- MIFARE DESFire Light, NTAG413 DNA and other ISO14443A: identification and public NDEF.

Every successful operation goes into a
[log](https://valerio-vaccaro.github.io/ntag-studio/log.html) that can be exported to
CSV, with the memory dump and, optionally, the passwords.

## Installation

libnfc 1.7.1 or later is required.

```sh
sudo apt install libnfc-dev pkg-config   # Debian and Ubuntu
brew install libnfc pkgconf              # macOS

cargo install ntag-studio
```

The [releases](https://github.com/valerio-vaccaro/ntag-studio/releases) provide
binaries for Linux and macOS (x86-64 and ARM64) and Windows (x86-64). On Linux and
macOS they still need libnfc: on Debian and Ubuntu the `libnfc6` package is enough.
The Windows archive includes it.

To try the app without a reader, `ntag-studio --sim` adds simulated tags of every
configurable type.

> **Before using it on tags that matter**: MIFARE Classic, MIFARE DESFire and
> NTAG424 DNA support is tested only on simulated tags; the cryptography is also checked
> against published test vectors. Try it on a spare tag first.

## Usage

Connect the reader, press **Read tag** and open **Configure**. The
[guide](https://valerio-vaccaro.github.io/ntag-studio/usage.html) covers passwords, verification and factory reset; if the reader is not listed, see
[Troubleshooting](https://valerio-vaccaro.github.io/ntag-studio/troubleshooting.html).
You can close the app at any time: it releases the reader, after completing any write in
progress.

## Development

`cargo test` exercises protocols and interface on simulated tags, with no hardware.
Tests, images and releases are described in
[Development](https://valerio-vaccaro.github.io/ntag-studio/development.html).

## License

[MIT](LICENSE)

---
title: MIFARE Classic
parent: Capabilities by tag type
nav_order: 2
---

# MIFARE Classic

| | Mini | 1K | 4K |
| --- | --: | --: | --: |
| Sectors | 5 | 16 | 40 |
| 16-byte blocks | 20 | 64 | 256 |
| NDEF space (bytes) | 192 | 720 | 3360 |

Each sector has two keys, A and B, and its own access conditions.

## Reading

![Sectors of a MIFARE Classic 1K](../images/classic-read.png)

The app tries the keys in the sidebar and the public ones:

| Key | Use |
| --- | --- |
| `FFFFFFFFFFFF` | Factory |
| `A0A1A2A3A4A5` | MAD |
| `D3F7D3F7D3F7` | NDEF |
| `B0B1B2B3B4B5`, `000000000000` | Other common values |

For each sector it then shows the keys it found and who can read, write and change
the keys. Opened sectors also give access to the NDEF message and the blocks. The
app does not recover unknown keys.

## Configuration

![Configuring a MIFARE Classic 1K](../images/classic-configure.png)

### URL

Formats as many sectors as needed for NDEF, starting from sector 1, and updates the
index (MAD) in sector 0. On the 4K, URLs that do not fit in the first 16 sectors
continue from sector 17, with a second index in sector 16. The previous content of
these sectors is lost. Writing can be restricted
to key B: choose one other than the factory key.

These tags do not insert dynamic data, so the URL cannot contain placeholders.

### Keys and access rights of a sector

| Combination | Read | Write | Change keys |
| --- | --- | --- | --- |
| Factory | A | A | A |
| A reads, B reads and writes | A or B | B | B |
| Read-only, can be reopened with B | A or B | nobody | B |

With all three, anyone who knows the keys can go back.

### Single block

Writes 16 bytes to a block. Block 0, which holds the UID, and the blocks that hold
the keys are excluded.

## Factory reset

Clears the blocks and restores the factory keys and access conditions. The keys of
every sector are needed: if one is missing, nothing is written. Block 0 is left as
it is.

## Limits

- CRYPTO1 encryption was broken years ago: do not use these tags for confidential
  data.
- iPhones and many Android phones cannot read them.

---
title: Log
nav_order: 5
---

# Log

The log lists successful operations: reads, writes, key changes and factory
resets.

![Log](images/log.png)

It is stored in `~/.local/share/ntag-studio/log.csv`, readable only by your user.
Simulated operations are kept in memory only.

## Memory dump

Each row holds the content of the tag. The **Dump** button copies it, with one page
or block per line.

| Tag | Dump content |
| --- | --- |
| NTAG21x, Ultralight | All pages |
| MIFARE Classic | All blocks |
| MIFARE DESFire, NTAG424 DNA | NDEF message |
| Others | None |

Unreadable parts are replaced by dashes.

## With or without passwords

**Also save passwords and keys** decides what goes into new rows, and is remembered
across restarts.

| | Off (default) | On |
| --- | --- | --- |
| NTAG21x password | Not saved | Saved, if used in the operation |
| MIFARE Classic keys | Masked in the dump | Saved, in the dump too |
| MIFARE DESFire keys | Not saved | Those in the sidebar are saved, if the card is protected |
| NTAG424 DNA keys | Not saved | Key 0 in use and any key just changed are saved |

Saved secrets stay in the file **in clear text**. When you turn the option off,
**Remove saved ones** deletes them from existing rows too.

## Export

**Export CSV** saves every row. If any contain passwords, it asks whether to include
them: **Without passwords** or **With passwords**.

![Exporting the log](images/log-export.png)

| Column | Content |
| --- | --- |
| `date` | Local date and time |
| `operation` | `Read`, `Program`, `Reset`, `Key change`, `Block write` |
| `type`, `uid` | Tag type and UID |
| `url_template` | URL written, with placeholders |
| `url_read` | URL read back from the tag |
| `mirror`, `counter` | Dynamic data and number of reads |
| `protection`, `permanent_locks` | Active protection and permanent locks |
| `reader` | Reader used |
| `dump` | Memory in hexadecimal, with parts separated by spaces |
| `password` | Passwords and keys, if saved |

## Clearing

**Clear log** deletes, after a confirmation, either the reads only
(**Reads only**) or every row (**Everything**). It cannot be undone: export the CSV
first if you want to keep the data.

![Clearing the log](images/log-clear.png)

---
title: Usage
nav_order: 3
---

# Usage

1. Choose the reader and press **Connect**. If it is not listed, press
   **Search**.
2. Press **Read tag** and hold the tag near the antenna.
3. Open **Configure**: the form depends on the tag you read. A form
   prepared for one tag type is never written to another.
4. Confirm. The dialog sums up the effects and shows any passwords and keys you
   need to write down.

![Write confirmation](images/confirm.png)

You can write the same form to several tags of the same type, one after another.
**Edit in “Configure”** fills the form with the URL read from the tag
and, for NTAG21x, DESFire and NTAG424 DNA, with its settings.

## Current passwords and keys

If the tag is already protected, enter its secrets in the sidebar, in hexadecimal:

| Tag | What is needed | Digits |
| --- | --- | --- |
| NTAG213/215/216 | Password | 8 |
| MIFARE Classic | One or more sector keys, separated by commas | 12 each |
| MIFARE DESFire | Card master key and NDEF application key, separated by commas | 32 each |
| NTAG424 DNA | Key 0; leave empty for the factory key | 32 |

After a successful write, the field already contains the new secrets.

## Write verification

Before writing, the app checks that the operation is possible; if a key is missing
or a page is locked, the tag is left untouched. It then reads data and
configuration back and reports any difference. Permanent locks are applied last,
once everything else has been verified.

## Closing the app

You can close the app at any time, with Ctrl+C too: it releases the reader before
ending. If a write is in progress, keep the tag on the reader until the window
disappears. See [Troubleshooting](troubleshooting.md#the-app-was-closed-during-an-operation)
for forced kills.

## Factory reset

**Reset** returns the tag to its factory state. What is erased, and
what remains, depends on the [tag type](tag/index.md).

---
title: MIFARE DESFire
parent: Capabilities by tag type
nav_order: 3
---

# MIFARE DESFire

| | EV1, EV2, EV3 | First generation (EV0) | Light |
| --- | --- | --- | --- |
| Reading | Full | Applications and files | Type, UID, version, NDEF |
| Configuration | Yes | No | No |

## Reading

![Reading a MIFARE DESFire EV1](../images/desfire-read.png)

- UID, chip version, memory size and free memory.
- NDEF message.
- Applications, with the number and type of their keys.
- Files of each application: type, size, access rights and communication mode. The
  content of files other than NDEF is not read.
- Whether the card still has its factory master key.

Some cards list their applications or files only to those who have the key. Enter it
in the sidebar; several keys can be separated by commas.

## Configuration

![Configuring a MIFARE DESFire EV1](../images/desfire-configure.png)

### URL

On the first write, the app creates the NDEF application `000001` with a 1024-byte
file. Later writes reuse it. Other applications are not touched.

These cards do not insert dynamic data, so the URL cannot contain placeholders.

### Write protection

**Write only with a key** assigns an AES key to the NDEF application. Reading remains
free, so phones can still open the URL.

Change the card master key too: with the factory one, anyone can erase the card.

### Card master key

It is needed to format the card and, depending on the card's settings, to create
applications. From the factory it is a DES key of all zeros; the app replaces it with
an AES key.

> **Write the keys down.** Without the master key the card can no longer be
> formatted; without the NDEF application key the URL can no longer be changed.

## Factory reset

Formats the card: **every application is deleted**, including those created by
others, and the factory master key is restored. The current master key is needed.

## Limits

- On cards issued by others, such as badges and tickets, the keys are usually unknown:
  the app reads only what is public and does not recover keys.
- An NDEF application with an unusual layout can only be read.
- 3K3DES keys, EV2 secure messaging and changing the keys of other applications are
  not supported.

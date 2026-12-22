---
title: Troubleshooting
nav_order: 6
---

# Troubleshooting

## The reader is not listed

- `nfc-list` must see it; if it does not, the problem is outside the app.
- `pcscd` may be holding the reader (typical with the ACR122U):

  ```sh
  sudo systemctl stop pcscd.socket pcscd
  ```

- The `pn533_usb` and `pn533` kernel modules must be blacklisted. Debian's libnfc
  package already does this.
- UART and I²C readers must be declared in `/etc/nfc/libnfc.conf`, for example:

  ```text
  device.connstring = "pn532_uart:/dev/ttyUSB0"
  ```

  For serial readers, your user must belong to the `dialout` group.

### Windows

- PN53x USB readers (such as the SCL3711) need the WinUSB driver, which
  [Zadig](https://zadig.akeo.ie/) can install. Other programs that use the reader
  through its original driver stop seeing it.
- The ACR122U is also looked for through the Windows smart card service, with its
  original driver.
- For serial readers, set an environment variable before starting the app:
  `LIBNFC_DEVICE=pn532_uart:COM3`.

## The reader was unplugged

The app reports it within a couple of seconds and keeps looking for it until you plug
it back in. When it reappears in the list, press **Connect**.

## The app was closed during an operation

Closing the window, pressing Ctrl+C or ending the desktop session always releases the
reader. A read stops immediately; a write in progress is completed first, so the tag
is not left half written. If you close the window, that write is logged as usual; after
Ctrl+C or `kill` it may be missing from the [log](log.md). Pressing Ctrl+C a second time ends the app without waiting.

After a forced kill (`kill -9`) or a crash the app cannot release the reader itself.
The system does it, and the next connection retries if the reader does not answer. If
it still fails, unplug the reader and plug it back in.

## The tag does not read reliably

- Keep it still on the antenna until the operation ends.
- Use one tag at a time: with two tags close together, reading may fail.

## A write was interrupted

Put the tag back on the reader and repeat the operation. If it turns out to be
protected, try both the previous password or key and the new one, shown in the
confirmation dialog.

#!/usr/bin/env bash
# Builds libnfc.dll for 64-bit Windows, as no Windows package provides it.
# Usage: build-libnfc-windows.sh PREFIX
#
# Needs clang for MinGW (CC), pkg-config and libusb-compat. libnfc's own CMake
# files are not used: on a Windows host they force a 32-bit build.
set -euo pipefail

version=1.8.0
sha256=6d9ad31c86408711f0a60f05b1933101c7497683c2e0d8917d1611a3feba3dd5

mkdir -p "$1"
prefix=$(cd "$1" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

curl -fsSL --retry 3 -o libnfc.tar.bz2 \
  "https://github.com/nfc-tools/libnfc/releases/download/libnfc-$version/libnfc-$version.tar.bz2"
echo "$sha256  libnfc.tar.bz2" | sha256sum -c -
tar xjf libnfc.tar.bz2
cd "libnfc-$version"

# libnfc expects libusb-win32. libusb-compat works with the WinUSB driver
# instead, has a different header name and reports timeouts as ETIMEDOUT.
sed -i -e 's/<lusb0_usb.h>/<errno.h>\n#include <usb.h>/' \
  -e 's/USB_TIMEDOUT 116/USB_TIMEDOUT ETIMEDOUT/' libnfc/buses/usbbus.h
grep -q 'USB_TIMEDOUT ETIMEDOUT' libnfc/buses/usbbus.h
grep -q '<usb.h>' libnfc/buses/usbbus.h
# Workarounds for old MinGW versions: they change ETIMEDOUT and drop the length
# limit of snprintf.
sed -i -E '/define (snprintf\(S, n|ETIMEDOUT|ENOTSUP|ECONNABORTED)/d' contrib/windows.h
if grep -q WSAETIMEDOUT contrib/windows.h; then exit 1; fi
# These buffers are declared as arrays of pointers.
sed -i 's/char \*str\[32\]/char str[256]/' contrib/win32/stdlib.c

cat > config.h <<END
#include "contrib/windows.h"
#define PACKAGE_NAME "libnfc"
#define PACKAGE_VERSION "$version"
#define PACKAGE_STRING "libnfc $version"
END

mkdir -p "$prefix/bin" "$prefix/lib/pkgconfig"
# shellcheck disable=SC2046
"${CC:-clang}" -shared -O2 -std=gnu99 -fgnu89-inline -w \
  -DHAVE_CONFIG_H -Dnfc_EXPORTS -DLOG -DENVVARS \
  -DDRIVER_PN53X_USB_ENABLED -DDRIVER_ACR122_USB_ENABLED \
  -DDRIVER_ACR122_PCSC_ENABLED -DDRIVER_ACR122S_ENABLED \
  -DDRIVER_ARYGON_ENABLED -DDRIVER_PN532_UART_ENABLED \
  -I. -Iinclude -Icontrib/win32 -Ilibnfc -Ilibnfc/buses -Ilibnfc/chips -Ilibnfc/drivers \
  $(pkg-config --cflags libusb) \
  libnfc/{nfc,nfc-device,nfc-emulation,nfc-internal,conf,log}.c \
  libnfc/{iso14443,mirror,target}-subr.c \
  libnfc/chips/pn53x.c libnfc/buses/usbbus.c \
  libnfc/drivers/{pn53x_usb,acr122_usb,acr122_pcsc,acr122s,arygon,pn532_uart}.c \
  contrib/win32/stdlib.c contrib/win32/libnfc/log-internal.c \
  contrib/win32/libnfc/buses/uart.c \
  -o "$prefix/bin/libnfc.dll" -Wl,--out-implib,"$prefix/lib/libnfc.dll.a" \
  -Wl,-Bstatic $(pkg-config --static --libs libusb) -Wl,-Bdynamic -lwinscard -lws2_32
cp COPYING "$prefix/COPYING.libnfc"
# libusb is linked into the DLL.
cp "$(pkg-config --variable=libdir libusb-1.0)/../share/licenses/libusb/COPYING" \
  "$prefix/COPYING.libusb"

# pkg-config and rustc are native programs: they need a Windows path.
native=$prefix
if command -v cygpath > /dev/null; then native=$(cygpath -m "$prefix"); fi
cat > "$prefix/lib/pkgconfig/libnfc.pc" <<END
Name: libnfc
Description: Near Field Communication library
Version: $version
Libs: -L$native/lib -lnfc
Cflags:
END

# BusyBox 1.36.1 for Gen5W diagnostics

The independent command-line utility in bin/busybox is the unmodified
bin/busybox.static file from Alpine Linux v3.20 main, armv7,
busybox-static-1.36.1-r31.apk (GPL-2.0-only).
Its SHA-256 is 3d31efecd4d09625a5d04597ad857f3475d35e6d63a3365912a7edd4c60770a5.
BusyBox is copyright its respective authors. See the AUTHORS and source
files in busybox-1.36.1.tar.bz2, and licenses/busybox.txt for the full
GNU General Public License version 2 and its warranty disclaimer.

This archive includes the original source tarballs and license notices
for BusyBox, musl, skalibs and utmps. The main/ directories contain Alpine
build recipes, configuration, patches and installation files from aports
commit 5842f00d25a8fd0ecce5429c5748a037e05507db. Alpine-PKGINFO.txt
identifies the binary package. To rebuild, use Alpine v3.20 armv7 with
abuild, put the matching tarballs in the distfiles cache and run abuild
-r in main/busybox. APKBUILD derives the static configuration from
busyboxconfig, applies patches, and builds the busybox-static subpackage.
The vehicle package only renames the standalone tool and grants the
owner read, write and execute permission. No setuid bit or applet links.

https://busybox.net/
https://pkgs.alpinelinux.org/package/v3.20/main/armv7/busybox-static
https://gitlab.alpinelinux.org/alpine/aports/-/tree/5842f00d25a8fd0ecce5429c5748a037e05507db/main/busybox

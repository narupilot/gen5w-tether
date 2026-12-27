#!/system/bin/sh
# NEMESIS 1.16.9 extracts files with mode 0644. Only the packaged helper
# needs execution permission. Never change a system or another package's file.
[ "$#" -eq 0 ] || exit 2
root=/data/nemesis/apps/5w.bluelink.tethering
[ "$(pwd -P)" = "$root" ] || exit 1
[ -d "$root/bin" ] && [ ! -L "$root/bin" ] || exit 1
[ -f "$root/bin/busybox" ] && [ ! -L "$root/bin/busybox" ] || exit 1
/system/bin/chmod 0700 "$root/bin/busybox"

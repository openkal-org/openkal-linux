#!/usr/bin/env bash
# Volumes whose power can be taken, for tests/names_outlast_a_loss_of_power.cpp. Asks for root, and for nothing but the kernel's
# own mapping of devices.
#
#   volume.sh make <format> <directory>     a volume of 512 MB, mounted there; prints nothing
#   volume.sh cut <directory>               what is on its device now is what a computer finds that is switched on again
#
# The device is held still, which has the file system write nothing first (`--nolockfs'), and what is on it is copied. The volume
# is then the copy: what the file system had only in memory never came there.
set -euo pipefail
do=${1:?make or cut}; if [ "$do" = make ]; then format=${2:?a format}; shift; fi; at=${2:?a directory}
name=power-$(basename "$at"); device=/dev/mapper/$name; file=/var/tmp/$name.img
switched_on() { loop=$(losetup --find --show "$file"); dmsetup create "$name" --table "0 $(blockdev --getsz "$loop") linear $loop 0"; }
case $do in
  make)
    truncate -s 512M "$file"; switched_on
    case $format in ext4) mkfs.ext4 -qF "$device" ;; xfs|btrfs|f2fs) "mkfs.$format" -f "$device" > /dev/null ;; *) echo "no $format here" >&2; exit 2 ;; esac
    mkdir -p "$at"; mount "$device" "$at"; chmod 777 "$at" ;;
  cut)
    loop=$(losetup --noheadings --output NAME --associated "$file" | tr -d ' ')
    dmsetup suspend --nolockfs "$name"; cp --sparse=always "$file" "$file.then"; dmsetup resume "$name"
    # What is found then is copied by now. A program of the computer's that looks at new volumes may have a file open here for a moment.
    for left in $(seq 50 -1 0); do if [ "$left" = 0 ]; then umount "$at"; elif umount "$at" 2> /dev/null; then break; else sleep 0.1; fi; done
    dmsetup remove --retry "$name"; losetup --detach "$loop"
    mv "$file.then" "$file"; switched_on; mount "$device" "$at" ;;
esac

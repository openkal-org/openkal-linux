#!/usr/bin/env bash
# Volumes whose power can be taken, for tests/names_outlast_a_loss_of_power.cpp: the kernel's device mapper lies between the file
# system and its device, and from one moment on drops what is written (dm-flakey, `drop_writes'). Asks for root.
#
#   volume.sh make <format> <directory>     a volume of 512 MB, mounted there; prints nothing
#   volume.sh cut <directory>               whatever is not on the device now never comes there; mounted again as a computer finds it
set -euo pipefail
do=${1:?make or cut}; if [ "$do" = make ]; then format=${2:?a format}; shift; fi; at=${2:?a directory}
name=power-$(basename "$at"); device=/dev/mapper/$name; file=/var/tmp/$name.img
table() { local size; size=$(blockdev --getsz "$loop"); echo "0 $size flakey $loop 0 $1"; }
case $do in
  make)
    truncate -s 512M "$file"; loop=$(losetup --find --show "$file")
    dmsetup create "$name" --table "$(table "180 0")"
    case $format in ext4) mkfs.ext4 -qF "$device" ;; xfs|btrfs|f2fs) "mkfs.$format" -f "$device" > /dev/null ;; *) echo "no $format here" >&2; exit 2 ;; esac
    mkdir -p "$at"; mount "$device" "$at"; chmod 777 "$at" ;;
  cut)
    loop=$(losetup --noheadings --output NAME --associated "$file" | tr -d ' ')
    dmsetup suspend --nolockfs "$name"; dmsetup load "$name" --table "$(table "0 180 1 drop_writes")"; dmsetup resume "$name"
    umount "$at"
    dmsetup suspend "$name"; dmsetup load "$name" --table "$(table "180 0")"; dmsetup resume "$name"
    mount "$device" "$at" ;;
esac

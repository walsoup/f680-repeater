#!/bin/sh
# pre_cspd.sh -- dead-man-switched pre-cspd bind-mount of custom mt7603e_ap.ko.
# Invoked by /etc/rcS.d/S99autorun AFTER S99autorun deletes+syncs /userconfig/try_mt7603.
# On successful boot, repeater_up.sh re-arms /userconfig/try_mt7603 when
# /userconfig/mt7603_persist exists; if a boot ever hangs/panics, a single
# power-cycle automatically falls back to stock /kmodule/mt7603e_ap.ko.

MOD=/userconfig/mt7603e_ap.ko
TARGET=/kmodule/mt7603e_ap.ko
SIZE_FILE=/userconfig/mt7603e_ap.size

echo "=== pre_cspd $(date) ==="
echo "flag=seen_removed_synced_by_S99autorun"

SIZE=0
if [ -f "$MOD" ] && [ ! -L "$MOD" ]; then
    SIZE=$(ls -l "$MOD" 2>/dev/null | awk '{print $5}')
fi

EXPECT=""
if [ -f "$SIZE_FILE" ]; then
    EXPECT=$(awk 'NR==1 {print $1; exit}' "$SIZE_FILE" 2>/dev/null)
fi

VALID=0
if [ -n "$EXPECT" ]; then
    echo "src=$MOD src_size=${SIZE:-0} expect=$EXPECT"
    [ "$SIZE" = "$EXPECT" ] && VALID=1
else
    echo "src=$MOD src_size=${SIZE:-0} expect=>=1000000"
    if [ -n "$SIZE" ] && [ "$SIZE" -ge 1000000 ] 2>/dev/null; then
        VALID=1
        EXPECT="$SIZE"
    fi
fi

if [ "$VALID" = "1" ]; then
    mount --bind "$MOD" "$TARGET"
    RC=$?
    echo "mount_bind_rc=$RC"
    if [ "$RC" = "0" ]; then
        AFTER=$(ls -l "$TARGET" 2>/dev/null | awk '{print $5}')
        echo "target_size_after=${AFTER:-0}"
        if [ "$AFTER" != "$EXPECT" ]; then
            umount "$TARGET" 2>/dev/null
            echo "result=readback_mismatch_unmounted_fallback_stock"
        else
            echo "result=mounted_ok"
        fi
    else
        echo "result=mount_failed_fallback_stock"
    fi
else
    echo "result=src_invalid_fallback_stock"
fi
sync
exit 0

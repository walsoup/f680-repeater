#!/bin/sh
if [ -f /userconfig/try_mt7603 ]; then
    rm -f /userconfig/try_mt7603
    sync
    [ -x /userconfig/pre_cspd.sh ] && /userconfig/pre_cspd.sh >> /userconfig/mt7603_hook.log 2>&1
fi
( sleep 25; /userconfig/repeater_up.sh ) >/userconfig/repeater_boot.log 2>&1 &
exit 0

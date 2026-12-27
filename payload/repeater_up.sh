#!/bin/sh
# repeater_up.sh -- boot-time standalone dual-band / dual-uplink repeater bring-up.
# Supports UP_BAND='5g' (default), '2.4g', 'auto' (5G -> 2.4G fallback), and
# 'both' (simultaneous 5 GHz apcli0 + 2.4 GHz apclii0 ECMP multipath + failover).
# Never bridges apcli0/apclii0, never touches br0/wlan0 config DB, never starts telnetd.
trap '' HUP

if ! mkdir /tmp/f680_repeater_up.lock 2>/dev/null; then
    echo "repeater_up is already running; abort"
    exit 1
fi
trap 'rmdir /tmp/f680_repeater_up.lock 2>/dev/null' EXIT INT TERM

LOG=/userconfig/repeater_boot.log
exec > "$LOG" 2>&1

echo "=== repeater_up start ==="
date

killall -9 udhcpc eap_ttls ss-redir kcptun-client 2>/dev/null
sleep 1
iwpriv apcli0 set ApCliEnable=0 2>/dev/null
iwpriv apclii0 set ApCliEnable=0 2>/dev/null

# 0. Never leave apcli0 or apclii0 bridged into br0.
brctl delif br0 apcli0 2>/dev/null
brctl delif br0 apclii0 2>/dev/null

# 0b. Load upstream config early so we know which band(s) to bring up.
if [ ! -f /userconfig/upstream.conf ]; then
    echo "no /userconfig/upstream.conf; abort"
    exit 1
fi
. /userconfig/upstream.conf

[ -n "$UP_BAND" ] || UP_BAND='5g'
case "$UP_BAND" in
    5g|2.4g|auto|both) ;;
    *)
        echo "invalid UP_BAND='$UP_BAND' (expected 5g, 2.4g, auto, or both); abort"
        exit 1
        ;;
esac
echo "up_band=$UP_BAND"

if [ -z "$UP_SSID" ]; then
    echo "UP_SSID empty; abort"
    exit 1
fi
if [ -z "$UP_AUTH" ]; then
    if [ -n "$UP_PSK" ]; then
        UP_AUTH='wpa2-psk'
    else
        UP_AUTH='open'
    fi
fi

# Resolve 2.4 GHz target credentials (in 'both' mode, UP24_* overrides UP_* if set;
# otherwise 2.4 GHz reuses UP_* so both radios can join the same network or two
# completely different networks).
if [ "$UP_BAND" = "both" ] && [ -n "$UP24_SSID" ]; then
    C24_SSID="$UP24_SSID"
    C24_AUTH="$UP24_AUTH"
    C24_PSK="$UP24_PSK"
    C24_BSSID="$UP24_BSSID"
    C24_CHANNEL="$UP24_CHANNEL"
    C24_EAP_ID="$UP24_EAP_IDENTITY"
    C24_EAP_ANON="$UP24_EAP_ANON_ID"
    C24_EAP_CA="$UP24_EAP_CA"
    C24_EAP_TLS12="$UP24_EAP_TLS12_ONLY"
    C24_EAP_PASS=/userconfig/eap_pass_24g
    [ -f "$C24_EAP_PASS" ] || C24_EAP_PASS=/userconfig/eap_pass
else
    C24_SSID="$UP_SSID"
    C24_AUTH="$UP_AUTH"
    C24_PSK="$UP_PSK"
    C24_BSSID="${UP24_BSSID:-$UP_BSSID}"
    C24_CHANNEL="${UP24_CHANNEL:-$UP_CHANNEL}"
    C24_EAP_ID="$UP_EAP_IDENTITY"
    C24_EAP_ANON="$UP_EAP_ANON_ID"
    C24_EAP_CA="$UP_EAP_CA"
    C24_EAP_TLS12="$UP_EAP_TLS12_ONLY"
    C24_EAP_PASS=/userconfig/eap_pass
fi
if [ -z "$C24_AUTH" ]; then
    if [ -n "$C24_PSK" ]; then
        C24_AUTH='wpa2-psk'
    else
        C24_AUTH='open'
    fi
fi

# 1. Wait up to 90 s for the required driver(s) + APCLI interface(s).
NEED_5G=0
NEED_24G=0
case "$UP_BAND" in
    5g)   NEED_5G=1 ;;
    2.4g) NEED_24G=1 ;;
    auto) NEED_5G=1; NEED_24G=1 ;;
    both) NEED_5G=1; NEED_24G=1 ;;
esac

HAVE_5G=0
HAVE_24G=0
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45; do
    if [ -f /sys/module/mt7615_ap/sections/.bss ] && grep -q 'apcli0' /proc/net/dev 2>/dev/null; then
        HAVE_5G=1
    fi
    if [ -e /sys/class/net/apclii0 ] && grep -q '^mt7603e_ap ' /proc/modules 2>/dev/null; then
        HAVE_24G=1
    fi
    if [ "$UP_BAND" = "5g" ] && [ "$HAVE_5G" = "1" ]; then break; fi
    if [ "$UP_BAND" = "2.4g" ] && [ "$HAVE_24G" = "1" ]; then break; fi
    if [ "$UP_BAND" = "both" ] && [ "$HAVE_5G" = "1" ] && [ "$HAVE_24G" = "1" ]; then break; fi
    if [ "$UP_BAND" = "auto" ] && [ "$HAVE_5G" = "1" ]; then break; fi
    sleep 2
done

# Dead-man's switch re-arm: custom mt7603e_ap.ko booted cleanly with apclii0 present.
if [ -f /userconfig/mt7603_persist ] && [ "$HAVE_24G" = "1" ]; then
    echo 1 > /userconfig/try_mt7603
    sync
    echo "mt7603_persist=rearmed_try_mt7603"
fi

if [ "$UP_BAND" = "5g" ]; then
    if [ ! -f /sys/module/mt7615_ap/sections/.bss ]; then
        echo "timeout: mt7615_ap .bss missing"
        exit 1
    fi
    if ! grep -q 'apcli0' /proc/net/dev 2>/dev/null; then
        echo "timeout: apcli0 missing"
        exit 1
    fi
    echo "module + apcli0 ready"
elif [ "$UP_BAND" = "2.4g" ]; then
    if [ "$HAVE_24G" != "1" ]; then
        echo "timeout: apclii0 missing (custom mt7603e_ap.ko not loaded)"
        exit 1
    fi
    echo "module + apclii0 ready"
else
    echo "drivers ready: have_5g=$HAVE_5G have_24g=$HAVE_24G"
    if [ "$HAVE_5G" != "1" ] && [ "$HAVE_24G" != "1" ]; then
        echo "timeout: neither apcli0 nor apclii0 is available"
        exit 1
    fi
fi

sleep 5
ps 2>/dev/null | grep -E 'cspd|wlan_mgr' | sed -n '1,10p'

# 1b. Pin 5 GHz PCIe IRQ (wlan4) to CPU1 so softirqs do not contend with wlan0 on CPU0.
WLAN4_IRQ=$(awk -F: '/wlan4/{print $1+0;exit}' /proc/interrupts 2>/dev/null)
if [ -n "$WLAN4_IRQ" ] && [ "$WLAN4_IRQ" -gt 0 ] 2>/dev/null; then
    echo 2 > "/proc/irq/$WLAN4_IRQ/smp_affinity" 2>/dev/null
    WLAN4_AFF=$(cat "/proc/irq/$WLAN4_IRQ/smp_affinity" 2>/dev/null)
    echo "wlan4_irq=$WLAN4_IRQ smp_affinity=${WLAN4_AFF:-none}"
else
    echo "wlan4_irq=none smp_affinity=none"
fi

# ---------------------------------------------------------------------------
# Scan helpers
# ---------------------------------------------------------------------------
# Live 5 GHz Scan (BSSID-First, Same-SSID Fallback).
scan_resolve() {
    wlandiagcli scan 1 2>/dev/null | awk -v target_ssid="$UP_SSID" -v target_bssid="$UP_BSSID" '
        BEGIN {
            found_bssid = 0
            found_ssid = 0
            best_rssi = -9999
        }
        {
            for (i = 1; i <= NF; i++) {
                if (length($i) == 17 && split($i, oct, ":") == 6) {
                    bssid = $i
                    idx = index($0, bssid)
                    ssid = substr($0, 1, idx - 1)
                    sub(/[ \t]+$/, "", ssid)
                    rssi = $(i+1) + 0
                    ch = $(i+2) + 0

                    if (target_bssid != "" && tolower(bssid) == tolower(target_bssid)) {
                        exact_bssid = bssid
                        exact_ch = ch
                        found_bssid = 1
                    }
                    if (target_ssid != "" && ssid == target_ssid) {
                        if (found_ssid == 0 || rssi > best_rssi) {
                            best_rssi = rssi
                            best_bssid = bssid
                            best_ch = ch
                            found_ssid = 1
                        }
                    }
                    break
                }
            }
        }
        END {
            if (found_bssid) {
                print exact_bssid " " exact_ch
            } else if (found_ssid) {
                print best_bssid " " best_ch
            }
        }'
}

# Live 2.4 GHz Scan via MediaTek SiteSurvey (public mt7603e_ap.ko).
scan_resolve_24g() {
    iwpriv wlan0 set SiteSurvey=1 >/dev/null 2>&1
    sleep 3
    iwpriv wlan0 get_site_survey 2>/dev/null | awk -v target_ssid="$C24_SSID" -v target_bssid="$C24_BSSID" '
        BEGIN {
            found_bssid = 0
            found_ssid = 0
            best_sig = -9999
        }
        {
            if ($1 !~ /^[0-9]+$/) next
            ch = $2 + 0
            if (ch <= 0 || ch > 14) next
            bssid = ""
            bi = 0
            for (i = 3; i <= NF; i++) {
                if (length($i) == 17 && split($i, oct, ":") == 6) {
                    bssid = $i
                    bi = i
                    break
                }
            }
            if (bi == 0) next
            idx = index($0, bssid)
            prefix = substr($0, 1, idx - 1)
            sub(/^[ \t]*[0-9]+[ \t]+[0-9]+[ \t]+/, "", prefix)
            sub(/[ \t]+$/, "", prefix)
            ssid = prefix
            sig = $(bi+2) + 0

            if (target_bssid != "" && tolower(bssid) == tolower(target_bssid)) {
                exact_bssid = bssid
                exact_ch = ch
                found_bssid = 1
            }
            if (target_ssid != "" && ssid == target_ssid) {
                if (found_ssid == 0 || sig > best_sig) {
                    best_sig = sig
                    best_bssid = bssid
                    best_ch = ch
                    found_ssid = 1
                }
            }
        }
        END {
            if (found_bssid) {
                print exact_bssid " " exact_ch
            } else if (found_ssid) {
                print best_bssid " " best_ch
            }
        }'
}

# ---------------------------------------------------------------------------
# 5 GHz (apcli0) bring-up helper
# ---------------------------------------------------------------------------
bring_up_5g() {
    echo "--- [5G apcli0] start ---"
    if [ "$HAVE_5G" != "1" ]; then
        echo "[5G] mt7615_ap/apcli0 not available"
        return 1
    fi

    # Verify and clear mt7615 cg_hdswitch_on.
    B7=$(cat /sys/module/mt7615_ap/sections/.bss 2>/dev/null)
    echo "bss=$B7"
    CG=$(/userconfig/kmemtool /dev/kmem "$B7" f1c r)
    echo "cg_before=$CG"
    case "$CG" in
        01)
            /userconfig/kmemtool /dev/kmem "$B7" f1c w 00
            CG2=$(/userconfig/kmemtool /dev/kmem "$B7" f1c r)
            echo "cg_after=$CG2"
            if [ "$CG2" != "00" ]; then
                echo "cg write failed; abort 5G"
                return 1
            fi
            ;;
        00)
            echo "cg already 00"
            ;;
        *)
            echo "cg unexpected: $CG; abort 5G without writing"
            return 1
            ;;
    esac

    if [ "$UP_AUTH" = "wpa2-eap" ]; then
        if [ -z "$UP_EAP_IDENTITY" ] || [ ! -f /userconfig/eap_pass ] || [ ! -f /userconfig/eap_ttls ]; then
            echo "[5G] missing wpa2-eap config/eap_pass/eap_ttls"
            return 1
        fi
        chmod +x /userconfig/eap_ttls 2>/dev/null
        echo "auth=wpa2-eap identity=$UP_EAP_IDENTITY bssid=$UP_BSSID channel=$UP_CHANNEL"
    elif [ "$UP_AUTH" = "wpa2-psk" ]; then
        echo "auth=wpa2-psk ssid=$UP_SSID psk_len=${#UP_PSK} bssid=$UP_BSSID channel=$UP_CHANNEL"
    else
        echo "auth=open ssid=$UP_SSID bssid=$UP_BSSID channel=$UP_CHANNEL"
    fi

    # Disable any active/stuck apcli0 reconnect loop BEFORE scanning:
    # mt7615_ap's wlandiagcli scan 1 often returns empty when ApCliEnable=1
    # is retrying on a dead/hopped channel (e.g. after upstream DFS hop).
    ifconfig apcli0 up 2>/dev/null
    iwpriv apcli0 set ApCliEnable=0 2>/dev/null
    sleep 1

    echo "scanning 5G for live channel and bssid (target_ssid=$UP_SSID target_bssid=$UP_BSSID) ..."
    SCAN_RES=$(scan_resolve)
    if [ -z "$SCAN_RES" ]; then
        echo "scan did not match target; retrying after 2s"
        sleep 2
        SCAN_RES=$(scan_resolve)
    fi
    if [ -z "$SCAN_RES" ]; then
        echo "scan still empty; retrying after 4s"
        sleep 4
        SCAN_RES=$(scan_resolve)
    fi

    if [ -n "$SCAN_RES" ]; then
        RESOLVED_BSSID=$(echo "$SCAN_RES" | awk '{print $1}')
        RESOLVED_CH=$(echo "$SCAN_RES" | awk '{print $2}')
        echo "scan resolved: bssid=$RESOLVED_BSSID channel=$RESOLVED_CH"
        BSSID="$RESOLVED_BSSID"
        CH="$RESOLVED_CH"
        echo "$BSSID $CH" > /userconfig/last_5g_scan 2>/dev/null
    else
        SAVED_SCAN=$(cat /userconfig/last_5g_scan 2>/dev/null)
        SAVED_BSSID=$(echo "$SAVED_SCAN" | awk '{print $1}')
        SAVED_CH=$(echo "$SAVED_SCAN" | awk '{print $2}')
        if [ -n "$SAVED_BSSID" ] && [ -n "$SAVED_CH" ] && [ "$SAVED_CH" -gt 14 ] 2>/dev/null; then
            echo "scan found nothing; falling back to last live bssid=$SAVED_BSSID channel=$SAVED_CH"
            BSSID="$SAVED_BSSID"
            CH="$SAVED_CH"
        else
            echo "scan found nothing; falling back to saved bssid=$UP_BSSID channel=$UP_CHANNEL"
            BSSID="$UP_BSSID"
            CH="$UP_CHANNEL"
        fi
    fi

    if [ -z "$CH" ] || [ "$CH" -le 14 ] 2>/dev/null; then
        echo "[5G] target 5G channel unresolved (ch='$CH')"
        return 1
    fi
    echo "target bssid=$BSSID channel=$CH"

    TARGET_BSSID="$BSSID"
    if [ "$UP_AUTH" = "wpa2-eap" ]; then
        echo "initiating wpa2-eap association on channel $CH bssid $TARGET_BSSID"
        ifconfig apcli0 up
        ifconfig apcli0 txqueuelen 100
        iwpriv apcli0 set ApCliEnable=0
        sleep 1
        iwpriv wlan4 set Channel="$CH"
        iwpriv apcli0 set ApCliMWDS=0
        iwpriv apcli0 set ApCliAuthMode=WPA2
        iwpriv apcli0 set ApCliEncrypType=AES
        iwpriv apcli0 set "ApCliSsid=$UP_SSID"
        [ -n "$TARGET_BSSID" ] && iwpriv apcli0 set "ApCliBssid=$TARGET_BSSID"
        iwpriv apcli0 set ApCliPMFMFPC=1
        iwpriv apcli0 set ApCliPMFMFPR=0
        iwpriv apcli0 set ApCliPMFSHA256=1

        TXT=$(cat /sys/module/mt7615_ap/sections/.text 2>/dev/null)
        if [ -z "$TXT" ]; then
            echo "mt7615_ap .text section missing; abort 5G"
            return 1
        fi
        RSN1_BYTE=$(/userconfig/kmemtool /dev/kmem "$TXT" 90e08 r 2>/dev/null)
        RSN2_BYTE=$(/userconfig/kmemtool /dev/kmem "$TXT" 4b91c r 2>/dev/null)
        RSN3_BYTE=$(/userconfig/kmemtool /dev/kmem "$TXT" 11ca57 r 2>/dev/null)
        echo "wpamakersnie_byte=$RSN1_BYTE apclimassoc_byte=$RSN2_BYTE pmf_bip_byte=$RSN3_BYTE text=$TXT"
        case "$RSN1_BYTE" in 90|d0) ;; *) echo "unsupported mt7615 site1 '$RSN1_BYTE'"; return 1 ;; esac
        case "$RSN2_BYTE" in 90|d0) ;; *) echo "unsupported mt7615 site2 '$RSN2_BYTE'"; return 1 ;; esac
        case "$RSN3_BYTE" in 1a|ea) ;; *) echo "unsupported mt7615 site3 '$RSN3_BYTE'"; return 1 ;; esac

        if [ "$RSN1_BYTE" = "d0" ] && [ "$RSN2_BYTE" = "d0" ] && [ "$RSN3_BYTE" = "ea" ]; then
            echo "all three rsn/pmf sites already patched (d0, d0, ea); skipping insmod"
        else
            if [ ! -f /userconfig/f680_rsn_patch.ko ]; then
                echo "f680_rsn_patch.ko missing (onboard with --enterprise)"
                return 1
            fi
            rmmod f680_rsn_patch 2>/dev/null
            insmod /userconfig/f680_rsn_patch.ko
            INS_RC=$?
            rmmod f680_rsn_patch 2>/dev/null
            RSN1_AFTER=$(/userconfig/kmemtool /dev/kmem "$TXT" 90e08 r 2>/dev/null)
            RSN2_AFTER=$(/userconfig/kmemtool /dev/kmem "$TXT" 4b91c r 2>/dev/null)
            RSN3_AFTER=$(/userconfig/kmemtool /dev/kmem "$TXT" 11ca57 r 2>/dev/null)
            echo "rsn_patch_insmod_rc=$INS_RC site1_after=$RSN1_AFTER site2_after=$RSN2_AFTER site3_after=$RSN3_AFTER"
            if [ "$INS_RC" -ne 0 ]; then return 1; fi
            if [ "$RSN3_AFTER" = "1a" ]; then
                /userconfig/kmemtool /dev/kmem "$TXT" 11ca57 w ea
                RSN3_AFTER=$(/userconfig/kmemtool /dev/kmem "$TXT" 11ca57 r 2>/dev/null)
            fi
            if [ "$RSN1_AFTER" != "d0" ] || [ "$RSN2_AFTER" != "d0" ] || [ "$RSN3_AFTER" != "ea" ]; then
                echo "rsn patch readback failed"
                return 1
            fi
        fi

        iwpriv apcli0 set ApCliEnable=1

        echo "waiting for 5G L2 association..."
        l2_ok=0
        for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
            if /userconfig/eap_ttls --verify-kmem 2>/dev/null | grep -q '0x00004001'; then
                l2_ok=1
                break
            fi
            sleep 1
        done
        if [ "$l2_ok" -ne 1 ]; then
            echo "5G L2 association failed (0x00004001 not reached)"
            wlandiagcli show assochistory 1 2>/dev/null | awk '{ l[NR]=$0 } END { s=NR-11; if (s<1) s=1; for (i=s; i<=NR; i++) print l[i] }'
            return 1
        fi
        echo "5G L2 association OK"

        run_eap_5g() {
            TLS_FLAG="$1"
            set -- /userconfig/eap_ttls --iface apcli0 --pmk-inject kmem \
                --bssid "$TARGET_BSSID" --identity "$UP_EAP_IDENTITY" \
                --password-file /userconfig/eap_pass
            [ -n "$UP_EAP_CA" ] && set -- "$@" --ca "$UP_EAP_CA"
            [ -n "$UP_EAP_ANON_ID" ] && set -- "$@" --anon-identity "$UP_EAP_ANON_ID"
            if [ -n "$TLS_FLAG" ]; then
                set -- "$@" "$TLS_FLAG"
            elif [ "$UP_EAP_TLS12_ONLY" = "1" ]; then
                set -- "$@" --tls12-only
            fi
            "$@"
        }

        echo "running 5G eap_ttls authentication..."
        run_eap_5g ""
        EAP_RC=$?
        if [ "$EAP_RC" -ne 0 ] && [ "$UP_EAP_TLS12_ONLY" != "1" ]; then
            echo "5G eap_ttls failed (rc=$EAP_RC); attempting fallback with --tls12-only"
            iwpriv apcli0 set ApCliEnable=0
            sleep 1
            iwpriv apcli0 set ApCliEnable=1
            l2_ok=0
            for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
                if /userconfig/eap_ttls --verify-kmem 2>/dev/null | grep -q '0x00004001'; then
                    l2_ok=1
                    break
                fi
                sleep 1
            done
            if [ "$l2_ok" -ne 1 ]; then return 1; fi
            run_eap_5g --tls12-only
            EAP_RC=$?
        fi
        if [ "$EAP_RC" -ne 0 ]; then
            echo "5G eap_ttls authentication failed (rc=$EAP_RC)"
            return 1
        fi
        echo "5G eap_ttls authentication succeeded"

        echo "waiting for 5G 4-way handshake (M4)..."
        for i in 1 2 3 4 5 6 7 8 9 10; do
            LAST=$(wlandiagcli show assochistory 1 2>/dev/null | sed -n '$p')
            case "$LAST" in
                *EAPOL_PAIR_MSG_4*) echo "association M4 seen: $LAST"; break ;;
            esac
            sleep 1
        done
    else
        assoc_5g() {
            ifconfig apcli0 up
            ifconfig apcli0 txqueuelen 100
            iwpriv apcli0 set ApCliEnable=0
            iwpriv wlan4 set Channel="$CH"
            iwpriv apcli0 set ApCliMWDS=0
            if [ "$UP_AUTH" = "wpa2-psk" ]; then
                iwpriv apcli0 set ApCliAuthMode=WPA2PSK
                iwpriv apcli0 set ApCliEncrypType=AES
                iwpriv apcli0 set "ApCliWPAPSK=$UP_PSK"
            else
                iwpriv apcli0 set ApCliAuthMode=OPEN
                iwpriv apcli0 set ApCliEncrypType=NONE
            fi
            iwpriv apcli0 set "ApCliSsid=$UP_SSID"
            [ -n "$TARGET_BSSID" ] && iwpriv apcli0 set "ApCliBssid=$TARGET_BSSID"
            iwpriv apcli0 set ApCliEnable=1
        }
        assoc_5g
        sleep 9
        LAST=$(wlandiagcli show assochistory 1 2>/dev/null | sed -n '$p')
        echo "assoc_last=$LAST"
        if [ "$UP_AUTH" = "wpa2-psk" ]; then
            case "$LAST" in
                *EAPOL_PAIR_MSG_4*) echo "association M4 seen" ;;
                *) echo "no M4 yet; retry once"; assoc_5g; sleep 9 ;;
            esac
        else
            case "$LAST" in
                *RX_AssocResponse*) echo "open association confirmed" ;;
                *) echo "no AssocResponse yet; retry once"; assoc_5g; sleep 9 ;;
            esac
        fi
    fi

    # 5G DHCP: last-lease unicast first, broadcast fallback.
    if [ ! -r /userconfig/udhcpc.script ]; then
        echo "ERROR: /userconfig/udhcpc.script missing"
        return 1
    fi
    rm -f /userconfig/lease_ok
    LAST_IP=""; LAST_PREFIX=""; LAST_GATEWAY=""; LAST_BROADCAST=""
    [ -f /userconfig/last_lease ] && . /userconfig/last_lease
    IP5_OK=0
    if [ -n "$LAST_IP" ] && [ -n "$LAST_GATEWAY" ]; then
        echo "[5G] using last lease $LAST_IP/$LAST_PREFIX gw $LAST_GATEWAY"
        ip addr flush dev apcli0
        if [ -n "$LAST_BROADCAST" ]; then
            ip addr add "$LAST_IP/$LAST_PREFIX" brd "$LAST_BROADCAST" dev apcli0
        else
            ip addr add "$LAST_IP/$LAST_PREFIX" dev apcli0
        fi
        /userconfig/udhcpc -i apcli0 -s /userconfig/udhcpc.script -n -f --server-ip "$LAST_GATEWAY" &
        DHC5_PID=$!
    else
        echo "[5G] no last lease; broadcast DHCP"
        /userconfig/udhcpc -i apcli0 -s /userconfig/udhcpc.script -n -f &
        DHC5_PID=$!
    fi
    for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
        if [ -f /userconfig/lease_ok ]; then IP5_OK=1; break; fi
        sleep 2
    done
    if [ "$IP5_OK" -eq 0 ]; then
        echo "[5G] DHCP attempt failed; broadcast fallback"
        kill "$DHC5_PID" 2>/dev/null
        ip addr flush dev apcli0 2>/dev/null
        rm -f /userconfig/lease_ok
        sleep 1
        /userconfig/udhcpc -i apcli0 -s /userconfig/udhcpc.script -n -f &
        DHC5_PID=$!
        for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
            if [ -f /userconfig/lease_ok ]; then IP5_OK=1; break; fi
            sleep 2
        done
    fi
    echo "ip_ok=$IP5_OK"
    ifconfig apcli0 2>/dev/null | sed -n '1,8p'
    if [ "$IP5_OK" = "1" ]; then
        return 0
    fi
    kill "$DHC5_PID" 2>/dev/null
    return 1
}

# ---------------------------------------------------------------------------
# 2.4 GHz (apclii0) bring-up helper (in-source ApCliPMK, zero /dev/kmem)
# ---------------------------------------------------------------------------
wait_l2_24g() {
    W24_BSSID="$1"
    for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        if [ -n "$W24_BSSID" ]; then
            if iwconfig apclii0 2>/dev/null | grep -qi "Access Point:.*$W24_BSSID"; then
                return 0
            fi
        else
            if iwconfig apclii0 2>/dev/null | grep -q 'Access Point: [0-9A-Fa-f][0-9A-Fa-f]:'; then
                return 0
            fi
        fi
        sleep 1
    done
    return 1
}

bring_up_24g() {
    echo "--- [2.4G apclii0] start ---"
    if [ "$HAVE_24G" != "1" ]; then
        echo "[2.4G] apclii0 not available (custom mt7603e_ap.ko not loaded)"
        return 1
    fi
    if [ "$C24_AUTH" = "wpa2-eap" ]; then
        if [ -z "$C24_EAP_ID" ] || [ ! -f "$C24_EAP_PASS" ] || [ ! -f /userconfig/eap_ttls ]; then
            echo "[2.4G] missing wpa2-eap config/password/eap_ttls"
            return 1
        fi
        chmod +x /userconfig/eap_ttls 2>/dev/null
        if ! /userconfig/eap_ttls --help 2>&1 | grep -q 'pmk-inject'; then
            echo "[2.4G] /userconfig/eap_ttls lacks --pmk-inject support"
            return 1
        fi
        echo "[2.4G] auth=wpa2-eap ssid=$C24_SSID bssid=$C24_BSSID channel=$C24_CHANNEL"
    elif [ "$C24_AUTH" = "wpa2-psk" ]; then
        echo "[2.4G] auth=wpa2-psk ssid=$C24_SSID psk_len=${#C24_PSK} bssid=$C24_BSSID channel=$C24_CHANNEL"
    else
        echo "[2.4G] auth=open ssid=$C24_SSID bssid=$C24_BSSID channel=$C24_CHANNEL"
    fi

    ifconfig apclii0 up 2>/dev/null
    iwpriv apclii0 set ApCliEnable=0 2>/dev/null
    sleep 1

    echo "[2.4G] scanning 2.4G for live channel and bssid (target_ssid=$C24_SSID target_bssid=$C24_BSSID) ..."
    SCAN24=$(scan_resolve_24g)
    if [ -z "$SCAN24" ]; then
        echo "[2.4G] scan did not match target; retrying after 2s"
        sleep 2
        SCAN24=$(scan_resolve_24g)
    fi
    if [ -n "$SCAN24" ]; then
        BSSID24=$(echo "$SCAN24" | awk '{print $1}')
        CH24=$(echo "$SCAN24" | awk '{print $2}')
        echo "[2.4G] scan resolved: bssid=$BSSID24 channel=$CH24"
        echo "$BSSID24 $CH24" > /userconfig/last_24g_scan 2>/dev/null
    else
        SAVED24=$(cat /userconfig/last_24g_scan 2>/dev/null)
        SB24=$(echo "$SAVED24" | awk '{print $1}')
        SC24=$(echo "$SAVED24" | awk '{print $2}')
        if [ -n "$SB24" ] && [ -n "$SC24" ] && [ "$SC24" -le 14 ] 2>/dev/null; then
            echo "[2.4G] scan found nothing; falling back to last live bssid=$SB24 channel=$SC24"
            BSSID24="$SB24"
            CH24="$SC24"
        else
            echo "[2.4G] scan found nothing; falling back to saved bssid=$C24_BSSID channel=$C24_CHANNEL"
            BSSID24="$C24_BSSID"
            CH24="$C24_CHANNEL"
        fi
    fi
    if [ -z "$CH24" ] || [ "$CH24" -gt 14 ] 2>/dev/null; then
        echo "[2.4G] target 2.4G channel unresolved (ch='$CH24')"
        return 1
    fi

    ifconfig apclii0 up
    ifconfig apclii0 txqueuelen 100
    iwpriv apclii0 set ApCliEnable=0
    sleep 1
    iwpriv wlan0 set Channel="$CH24"
    iwpriv apclii0 set ApCliMWDS=0 2>/dev/null

    if [ "$C24_AUTH" = "wpa2-eap" ]; then
        iwpriv apclii0 set ApCliAuthMode=WPA2
        iwpriv apclii0 set ApCliEncrypType=AES
        iwpriv apclii0 set "ApCliSsid=$C24_SSID"
        [ -n "$BSSID24" ] && iwpriv apclii0 set "ApCliBssid=$BSSID24"
        iwpriv apclii0 set ApCliPMFMFPC=1
        iwpriv apclii0 set ApCliPMFMFPR=0
        iwpriv apclii0 set ApCliPMFSHA256=1
        iwpriv apclii0 set ApCliEnable=1

        echo "[2.4G] waiting for L2 association..."
        if ! wait_l2_24g "$BSSID24"; then
            echo "[2.4G] L2 failed with PMF; retrying without PMF"
            iwpriv apclii0 set ApCliEnable=0
            sleep 1
            iwpriv apclii0 set ApCliPMFMFPC=0
            iwpriv apclii0 set ApCliPMFMFPR=0
            iwpriv apclii0 set ApCliPMFSHA256=0
            iwpriv apclii0 set ApCliEnable=1
            if ! wait_l2_24g "$BSSID24"; then
                echo "[2.4G] L2 association failed"
                iwconfig apclii0 2>&1
                return 1
            fi
        fi
        echo "[2.4G] L2 association OK"
        if [ -z "$BSSID24" ]; then
            BSSID24=$(iwconfig apclii0 2>/dev/null | awk '/Access Point:/ {for(i=1;i<=NF;i++) if($i ~ /^[0-9A-Fa-f]{2}:/) {print $i; exit}}')
        fi

        run_eap_24g() {
            TLS_FLAG="$1"
            set -- /userconfig/eap_ttls --iface apclii0 --pmk-inject iwpriv \
                --bssid "$BSSID24" --identity "$C24_EAP_ID" \
                --password-file "$C24_EAP_PASS"
            [ -n "$C24_EAP_CA" ] && set -- "$@" --ca "$C24_EAP_CA"
            [ -n "$C24_EAP_ANON" ] && set -- "$@" --anon-identity "$C24_EAP_ANON"
            if [ -n "$TLS_FLAG" ]; then
                set -- "$@" "$TLS_FLAG"
            elif [ "$C24_EAP_TLS12" = "1" ]; then
                set -- "$@" --tls12-only
            fi
            "$@"
        }

        echo "[2.4G] running eap_ttls --pmk-inject iwpriv..."
        run_eap_24g ""
        EAP24_RC=$?
        if [ "$EAP24_RC" -ne 0 ] && [ "$C24_EAP_TLS12" != "1" ]; then
            echo "[2.4G] eap_ttls failed (rc=$EAP24_RC); retrying with --tls12-only"
            iwpriv apclii0 set ApCliEnable=0
            sleep 1
            iwpriv apclii0 set ApCliEnable=1
            if ! wait_l2_24g "$BSSID24"; then return 1; fi
            run_eap_24g --tls12-only
            EAP24_RC=$?
        fi
        if [ "$EAP24_RC" -ne 0 ]; then
            echo "[2.4G] eap_ttls authentication failed (rc=$EAP24_RC)"
            return 1
        fi
        echo "[2.4G] eap_ttls authentication succeeded"
        sleep 3
    else
        if [ "$C24_AUTH" = "wpa2-psk" ]; then
            iwpriv apclii0 set ApCliAuthMode=WPA2PSK
            iwpriv apclii0 set ApCliEncrypType=AES
            iwpriv apclii0 set "ApCliWPAPSK=$C24_PSK"
        else
            iwpriv apclii0 set ApCliAuthMode=OPEN
            iwpriv apclii0 set ApCliEncrypType=NONE
        fi
        iwpriv apclii0 set "ApCliSsid=$C24_SSID"
        [ -n "$BSSID24" ] && iwpriv apclii0 set "ApCliBssid=$BSSID24"
        iwpriv apclii0 set ApCliEnable=1
        if ! wait_l2_24g "$BSSID24"; then
            echo "[2.4G] association failed; retrying once"
            iwpriv apclii0 set ApCliEnable=0
            sleep 1
            iwpriv apclii0 set ApCliEnable=1
            if ! wait_l2_24g "$BSSID24"; then
                echo "[2.4G] association failed after retry"
                return 1
            fi
        fi
        sleep 4
    fi

    # 2.4G DHCP (concurrent-safe with 5G via SO_REUSEADDR + SO_BINDTODEVICE).
    if [ ! -r /userconfig/udhcpc.script ]; then
        echo "ERROR: /userconfig/udhcpc.script missing"
        return 1
    fi
    rm -f /userconfig/lease_ok_24g
    LAST_IP=""; LAST_PREFIX=""; LAST_GATEWAY=""; LAST_BROADCAST=""
    [ -f /userconfig/last_lease_24g ] && . /userconfig/last_lease_24g
    IP24_OK=0
    if [ -n "$LAST_IP" ] && [ -n "$LAST_GATEWAY" ]; then
        echo "[2.4G] using last lease $LAST_IP/$LAST_PREFIX gw $LAST_GATEWAY"
        ip addr flush dev apclii0
        if [ -n "$LAST_BROADCAST" ]; then
            ip addr add "$LAST_IP/$LAST_PREFIX" brd "$LAST_BROADCAST" dev apclii0
        else
            ip addr add "$LAST_IP/$LAST_PREFIX" dev apclii0
        fi
        /userconfig/udhcpc -i apclii0 -s /userconfig/udhcpc.script -n -f --server-ip "$LAST_GATEWAY" &
        DHC24_PID=$!
    else
        echo "[2.4G] no last lease; broadcast DHCP"
        /userconfig/udhcpc -i apclii0 -s /userconfig/udhcpc.script -n -f &
        DHC24_PID=$!
    fi
    for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
        if [ -f /userconfig/lease_ok_24g ]; then IP24_OK=1; break; fi
        sleep 2
    done
    if [ "$IP24_OK" -eq 0 ]; then
        echo "[2.4G] DHCP attempt failed; broadcast fallback"
        kill "$DHC24_PID" 2>/dev/null
        ip addr flush dev apclii0 2>/dev/null
        rm -f /userconfig/lease_ok_24g
        sleep 1
        /userconfig/udhcpc -i apclii0 -s /userconfig/udhcpc.script -n -f &
        DHC24_PID=$!
        for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
            if [ -f /userconfig/lease_ok_24g ]; then IP24_OK=1; break; fi
            sleep 2
        done
    fi
    echo "ip24_ok=$IP24_OK"
    ifconfig apclii0 2>/dev/null | sed -n '1,8p'
    if [ "$IP24_OK" = "1" ]; then
        return 0
    fi
    kill "$DHC24_PID" 2>/dev/null
    return 1
}

# ---------------------------------------------------------------------------
# Execute selected band mode
# ---------------------------------------------------------------------------
UP5_OK=0
UP24_OK=0

case "$UP_BAND" in
    5g)
        bring_up_5g && UP5_OK=1
        ;;
    2.4g)
        bring_up_24g && UP24_OK=1
        ;;
    auto)
        if [ "$HAVE_5G" = "1" ] && bring_up_5g; then
            UP5_OK=1
        elif [ "$HAVE_24G" = "1" ]; then
            echo "[auto] 5 GHz unavailable/failed; falling back to 2.4 GHz (apclii0)"
            bring_up_24g && UP24_OK=1
        fi
        ;;
    both)
        if [ "$HAVE_5G" = "1" ]; then
            bring_up_5g && UP5_OK=1
        fi
        if [ "$HAVE_24G" = "1" ]; then
            bring_up_24g && UP24_OK=1
        fi
        ;;
esac

if [ "$UP5_OK" != "1" ] && [ "$UP24_OK" != "1" ]; then
    echo "ERROR: no upstream link came up (band=$UP_BAND up5=$UP5_OK up24=$UP24_OK)"
    exit 1
fi

# ---------------------------------------------------------------------------
# Routing, NAT, Firewall & Multi-WAN Deterministic Policy Routing
# ---------------------------------------------------------------------------
echo 1 > /proc/sys/net/ipv4/ip_forward
# Loose reverse-path filtering + strict ARP isolation are required when both
# apcli0 and apclii0 are active (especially on the same upstream subnet).
for _if in all default apcli0 apclii0; do
    echo 2 > "/proc/sys/net/ipv4/conf/${_if}/rp_filter" 2>/dev/null
    echo 1 > "/proc/sys/net/ipv4/conf/${_if}/arp_filter" 2>/dev/null
    echo 1 > "/proc/sys/net/ipv4/conf/${_if}/arp_ignore" 2>/dev/null
    echo 2 > "/proc/sys/net/ipv4/conf/${_if}/arp_announce" 2>/dev/null
done

setup_nat_iface() {
    NIF="$1"
    iptables -t nat -D POSTROUTING -o "$NIF" -j MASQUERADE 2>/dev/null
    iptables -t nat -A POSTROUTING -o "$NIF" -j MASQUERADE
    iptables -D FORWARD -i br0 -o "$NIF" -j ACCEPT 2>/dev/null
    iptables -D FORWARD -i "$NIF" -o br0 -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null
    iptables -I FORWARD 1 -i br0 -o "$NIF" -j ACCEPT
    iptables -I FORWARD 2 -i "$NIF" -o br0 -m state --state RELATED,ESTABLISHED -j ACCEPT
    iptables -D INPUT -i "$NIF" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null
    iptables -D INPUT -i "$NIF" -p udp --dport 68 -j ACCEPT 2>/dev/null
    iptables -I INPUT 1 -i "$NIF" -m state --state RELATED,ESTABLISHED -j ACCEPT
    iptables -I INPUT 2 -i "$NIF" -p udp --dport 68 -j ACCEPT
}

[ "$UP5_OK" = "1" ] && setup_nat_iface apcli0
[ "$UP24_OK" = "1" ] && setup_nat_iface apclii0

GW5=""
GW24=""
IP5=""
IP24=""
if [ "$UP5_OK" = "1" ] && [ -f /userconfig/last_lease ]; then
    GW5=$(awk -F'"' '/^LAST_GATEWAY=/{print $2; exit}' /userconfig/last_lease 2>/dev/null)
    IP5=$(awk -F'"' '/^LAST_IP=/{print $2; exit}' /userconfig/last_lease 2>/dev/null)
fi
if [ "$UP24_OK" = "1" ] && [ -f /userconfig/last_lease_24g ]; then
    GW24=$(awk -F'"' '/^LAST_GATEWAY=/{print $2; exit}' /userconfig/last_lease_24g 2>/dev/null)
    IP24=$(awk -F'"' '/^LAST_IP=/{print $2; exit}' /userconfig/last_lease_24g 2>/dev/null)
fi

clear_dual_mangle() {
    iptables -t mangle -D PREROUTING -i br0 -j F680_DUAL 2>/dev/null
    iptables -t mangle -F F680_DUAL 2>/dev/null
    iptables -t mangle -X F680_DUAL 2>/dev/null
    while ip rule del fwmark 0x65 2>/dev/null; do :; done
    while ip rule del fwmark 0x66 2>/dev/null; do :; done
}

apply_dual_mangle() {
    # Linux 4.1.25 IPv4 `ip route ... nexthop` ECMP is per-packet round-robin
    # (flow-hashed ECMP was only introduced in Linux 4.4), which breaks NATed
    # TCP/UDP streams by splitting packets of the same flow across two IPs.
    # Instead, keep a single primary default route in `main` and use stateless
    # per-destination-IP bitmask fwmarks (0x65 -> table 101 / apcli0,
    # 0x66 -> table 102 / apclii0) so every flow stays 100% pinned to one radio.
    W5="${UP_WEIGHT_5G:-1}"
    W24="${UP_WEIGHT_24G:-1}"
    LAN_NET=$(ip -4 route show dev br0 2>/dev/null | awk '/proto kernel/ {print $1; exit}')
    LAN_IP=$(ifconfig br0 2>/dev/null | awk '/inet addr/ {print $2}' | sed 's/addr://')
    if [ -n "$LAN_NET" ] && [ -n "$LAN_IP" ]; then
        ip route replace "$LAN_NET" dev br0 src "$LAN_IP" table 101 2>/dev/null
        ip route replace "$LAN_NET" dev br0 src "$LAN_IP" table 102 2>/dev/null
    fi
    [ -n "$GW5" ] && [ -n "$IP5" ] && ip route replace default via "$GW5" dev apcli0 src "$IP5" table 101 2>/dev/null
    [ -n "$GW24" ] && [ -n "$IP24" ] && ip route replace default via "$GW24" dev apclii0 src "$IP24" table 102 2>/dev/null

    while ip rule del fwmark 0x65 2>/dev/null; do :; done
    while ip rule del fwmark 0x66 2>/dev/null; do :; done
    ip rule add fwmark 0x65 table 101 priority 111 2>/dev/null
    ip rule add fwmark 0x66 table 102 priority 112 2>/dev/null

    iptables -t mangle -N F680_DUAL 2>/dev/null || true
    iptables -t mangle -F F680_DUAL
    iptables -t mangle -A F680_DUAL -d 192.168.0.0/16 -j RETURN
    iptables -t mangle -A F680_DUAL -d 10.0.0.0/8 -j RETURN
    iptables -t mangle -A F680_DUAL -d 172.16.0.0/12 -j RETURN
    iptables -t mangle -A F680_DUAL -d 100.64.0.0/10 -j RETURN
    iptables -t mangle -A F680_DUAL -d 127.0.0.0/8 -j RETURN
    iptables -t mangle -A F680_DUAL -d 224.0.0.0/4 -j RETURN
    iptables -t mangle -A F680_DUAL -d 255.255.255.255/32 -j RETURN

    if [ "$W5" -gt "$W24" ] 2>/dev/null; then
        if iptables -t mangle -A F680_DUAL -d 0.0.0.0/0.0.0.3 -j MARK --set-mark 0x65 2>/dev/null; then
            iptables -t mangle -A F680_DUAL -d 0.0.0.1/0.0.0.3 -j MARK --set-mark 0x65
            iptables -t mangle -A F680_DUAL -d 0.0.0.2/0.0.0.3 -j MARK --set-mark 0x65
            iptables -t mangle -A F680_DUAL -d 0.0.0.3/0.0.0.3 -j MARK --set-mark 0x66
        else
            iptables -t mangle -A F680_DUAL -d 0.0.0.0/1 -j MARK --set-mark 0x65
            iptables -t mangle -A F680_DUAL -d 128.0.0.0/2 -j MARK --set-mark 0x65
            iptables -t mangle -A F680_DUAL -d 192.0.0.0/2 -j MARK --set-mark 0x66
        fi
    elif [ "$W24" -gt "$W5" ] 2>/dev/null; then
        if iptables -t mangle -A F680_DUAL -d 0.0.0.0/0.0.0.3 -j MARK --set-mark 0x66 2>/dev/null; then
            iptables -t mangle -A F680_DUAL -d 0.0.0.1/0.0.0.3 -j MARK --set-mark 0x66
            iptables -t mangle -A F680_DUAL -d 0.0.0.2/0.0.0.3 -j MARK --set-mark 0x66
            iptables -t mangle -A F680_DUAL -d 0.0.0.3/0.0.0.3 -j MARK --set-mark 0x65
        else
            iptables -t mangle -A F680_DUAL -d 0.0.0.0/1 -j MARK --set-mark 0x66
            iptables -t mangle -A F680_DUAL -d 128.0.0.0/2 -j MARK --set-mark 0x66
            iptables -t mangle -A F680_DUAL -d 192.0.0.0/2 -j MARK --set-mark 0x65
        fi
    else
        if iptables -t mangle -A F680_DUAL -d 0.0.0.0/0.0.0.1 -j MARK --set-mark 0x65 2>/dev/null; then
            iptables -t mangle -A F680_DUAL -d 0.0.0.1/0.0.0.1 -j MARK --set-mark 0x66
        else
            iptables -t mangle -A F680_DUAL -d 0.0.0.0/1 -j MARK --set-mark 0x65
            iptables -t mangle -A F680_DUAL -d 128.0.0.0/1 -j MARK --set-mark 0x66
        fi
    fi

    iptables -t mangle -D PREROUTING -i br0 -j F680_DUAL 2>/dev/null
    iptables -t mangle -A PREROUTING -i br0 -j F680_DUAL
    ip route flush cache 2>/dev/null
}

clear_dual_mangle
if [ "$UP5_OK" = "1" ] && [ "$UP24_OK" = "1" ] && [ -n "$GW5" ] && [ -n "$GW24" ]; then
    ip route replace default via "$GW5" dev apcli0
    apply_dual_mangle
    echo "dual_uplink_policy=OK apcli0($GW5,w=${UP_WEIGHT_5G:-1}) + apclii0($GW24,w=${UP_WEIGHT_24G:-1})"
elif [ "$UP5_OK" = "1" ] && [ -n "$GW5" ]; then
    ip route replace default via "$GW5" dev apcli0
elif [ "$UP24_OK" = "1" ] && [ -n "$GW24" ]; then
    ip route replace default via "$GW24" dev apclii0
fi

# 7c. Fix dead IPv6 fallback stalls on br0 and tune Linux 4.1.25 TCP buffers.
echo 1 > /proc/sys/net/ipv6/conf/br0/disable_ipv6 2>/dev/null
ip6tables -D OUTPUT -o br0 -p icmpv6 --icmpv6-type 134 -j DROP 2>/dev/null
ip6tables -I OUTPUT 1 -o br0 -p icmpv6 --icmpv6-type 134 -j DROP 2>/dev/null
ip6tables -D FORWARD -i br0 -j REJECT 2>/dev/null
ip6tables -I FORWARD 1 -i br0 -j REJECT 2>/dev/null

echo 1048576 > /proc/sys/net/core/rmem_max 2>/dev/null
echo 1048576 > /proc/sys/net/core/wmem_max 2>/dev/null
echo "4096 65536 262144" > /proc/sys/net/ipv4/tcp_rmem 2>/dev/null
echo "4096 32768 262144" > /proc/sys/net/ipv4/tcp_wmem 2>/dev/null
echo 1 > /proc/sys/net/ipv4/tcp_sack 2>/dev/null

# 7d. Optional MTU=1438 TCPMSS clamping & transparent Shadowsocks gateway (RAM).
if [ "$SS_ENABLE" = "1" ] || [ -n "$UP_MSS" ]; then
    MSS_VAL="${UP_MSS:-1398}"
    iptables -t mangle -D FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$MSS_VAL" 2>/dev/null
    iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$MSS_VAL"
    if [ "$UP5_OK" = "1" ]; then
        iptables -t mangle -D OUTPUT -o apcli0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$MSS_VAL" 2>/dev/null
        iptables -t mangle -A OUTPUT -o apcli0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$MSS_VAL"
    fi
    if [ "$UP24_OK" = "1" ]; then
        iptables -t mangle -D OUTPUT -o apclii0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$MSS_VAL" 2>/dev/null
        iptables -t mangle -A OUTPUT -o apclii0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$MSS_VAL"
    fi
    echo "tcpmss_set=$MSS_VAL"
fi

KCP_ACTIVE=0
start_ss_stack() {
    SS_PASS_VAL=$(cat /userconfig/ss_pass 2>/dev/null)
    SS_PORT_VAL="${SS_PORT:-443}"
    SS_METHOD_VAL="${SS_METHOD:-chacha20-ietf-poly1305}"
    SS_BYPASS_IP="${SS_SERVER_IP:-$SS_SERVER}"
    SS_DNS_VAL="${SS_DNS:-1.1.1.1}"
    SS_TARGET_IP="$SS_SERVER"
    SS_TARGET_PORT="$SS_PORT_VAL"
    SS_POOL_VAL="0"
    KCP_ACTIVE=0

    if [ "$KCP_ENABLE" = "1" ]; then
        echo 0 > /proc/sys/vm/panic_on_oom 2>/dev/null
        ulimit -n 2048 2>/dev/null || true
        KCP_BIN=""
        if [ -x /userconfig/kcptun-client ]; then
            KCP_BIN=/userconfig/kcptun-client
        elif [ -f /mnt/usb1_1/kcptun-client ]; then
            KCP_BIN=/mnt/usb1_1/kcptun-client
        fi
        if [ -n "$KCP_BIN" ]; then
            if [ "$KCP_BIN" = "/userconfig/kcptun-client" ]; then
                KCP_RUN=/userconfig/kcptun-client
                rm -f /tmp/kcptun-client
            else
                cp "$KCP_BIN" /tmp/kcptun-client
                chmod 755 /tmp/kcptun-client
                KCP_RUN=/tmp/kcptun-client
            fi
            KCP_PORT_VAL="${KCP_PORT:-4000}"
            KCP_DS_VAL="${KCP_DS:-4}"
            KCP_PS_VAL="${KCP_PS:-2}"
            killall -9 kcptun-client 2>/dev/null
            (
                trap '' HUP
                "$KCP_RUN" -l 127.0.0.1:1443 -r "${SS_BYPASS_IP}:${KCP_PORT_VAL}" \
                    --conn 1 --smuxver 2 --mode fast2 --mtu 1350 \
                    --datashard "$KCP_DS_VAL" --parityshard "$KCP_PS_VAL" \
                    --crypt none --nocomp --keepalive 10 --keepalivetimeout 30 --ackstalltimeout 15 --closewait 30 \
                    --sndwnd 256 --rcvwnd 512 \
                    --sockbuf 524288 --smuxbuf 1048576 --streambuf 262144 \
                    --threads 2 --quiet </dev/null >/dev/null 2>&1 &
            )
            for _k in 1 2 3 4 5; do
                sleep 1
                if grep -qi '0100007F:05A3' /proc/net/tcp 2>/dev/null; then
                    KCP_ACTIVE=1
                    SS_TARGET_IP="127.0.0.1"
                    SS_TARGET_PORT="1443"
                    SS_POOL_VAL="0"
                    KPID=$(ps 2>/dev/null | awk '/kcptun-client/ && !/awk/ {print $1; exit}')
                    [ -n "$KPID" ] && echo 1000 > "/proc/${KPID}/oom_score_adj" 2>/dev/null
                    break
                fi
            done
            if [ "$KCP_ACTIVE" != "1" ]; then
                echo "kcptun-client failed to listen on 127.0.0.1:1443; falling back to direct ss-redir"
                killall -9 kcptun-client 2>/dev/null
            fi
        else
            echo "KCP_ENABLE=1 but kcptun-client not found; falling back to direct ss-redir"
        fi
    fi

    rm -f /tmp/ss-redir
    killall -9 ss-redir 2>/dev/null
    (
        trap '' HUP
        /userconfig/ss-redir -s "$SS_TARGET_IP" -p "$SS_TARGET_PORT" -b 0.0.0.0 -l 1081 -k "$SS_PASS_VAL" -m "$SS_METHOD_VAL" --pool "$SS_POOL_VAL" --dns-listen 0.0.0.0:5353 --dns-upstream "${SS_DNS_VAL}:53" --no-delay </dev/null >/dev/null 2>&1 &
    )
    sleep 1
}

if [ "$SS_ENABLE" = "1" ] && [ -x /userconfig/ss-redir ] && [ -n "$SS_SERVER" ] && [ -f /userconfig/ss_pass ]; then
    start_ss_stack
    iptables -t nat -N SHADOWSOCKS 2>/dev/null || true
    iptables -t nat -F SHADOWSOCKS
    iptables -t nat -A SHADOWSOCKS -d "${SS_BYPASS_IP}/32" -j RETURN
    iptables -t nat -A SHADOWSOCKS -d 0.0.0.0/8 -j RETURN
    iptables -t nat -A SHADOWSOCKS -d 10.0.0.0/8 -j RETURN
    iptables -t nat -A SHADOWSOCKS -d 100.64.0.0/10 -j RETURN
    iptables -t nat -A SHADOWSOCKS -d 127.0.0.0/8 -j RETURN
    iptables -t nat -A SHADOWSOCKS -d 169.254.0.0/16 -j RETURN
    iptables -t nat -A SHADOWSOCKS -d 172.16.0.0/12 -j RETURN
    iptables -t nat -A SHADOWSOCKS -d 192.168.0.0/16 -j RETURN
    iptables -t nat -A SHADOWSOCKS -d 224.0.0.0/4 -j RETURN
    iptables -t nat -A SHADOWSOCKS -d 240.0.0.0/4 -j RETURN
    iptables -t nat -A SHADOWSOCKS -p tcp -j REDIRECT --to-ports 1081
    iptables -t nat -D PREROUTING -i br0 -p tcp -j SHADOWSOCKS 2>/dev/null
    iptables -t nat -A PREROUTING -i br0 -p tcp -j SHADOWSOCKS
    iptables -D FORWARD -i br0 -p udp --dport 443 -j DROP 2>/dev/null
    iptables -I FORWARD 1 -i br0 -p udp --dport 443 -j DROP

    iptables -t nat -F F680_DNS 2>/dev/null
    iptables -t nat -D PREROUTING -i br0 -p udp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null
    iptables -t nat -A PREROUTING -i br0 -p udp --dport 53 -j REDIRECT --to-ports 5353
    echo "ss_redir_started=${SS_TARGET_IP}:${SS_TARGET_PORT} kcp=${KCP_ACTIVE} method=${SS_METHOD_VAL} dns=${SS_DNS_VAL}:5353"
else
    killall -9 kcptun-client ss-redir 2>/dev/null
    iptables -D FORWARD -i br0 -p udp --dport 443 -j DROP 2>/dev/null
    iptables -t nat -D PREROUTING -i br0 -p udp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null
    iptables -t nat -D PREROUTING -i br0 -p tcp -j SHADOWSOCKS 2>/dev/null
    iptables -t nat -F SHADOWSOCKS 2>/dev/null
    iptables -t nat -X SHADOWSOCKS 2>/dev/null
fi

# 8. Verify/log.
echo "=== brctl show ==="
brctl show 2>/dev/null
echo "=== routes ==="
ip route show 2>/dev/null | sed -n '1,12p'
echo "=== ip rule ==="
ip rule show 2>/dev/null | sed -n '1,10p'
echo "=== nat ==="
iptables -t nat -nvL POSTROUTING 2>/dev/null | sed -n '1,12p'
echo "=== forward ==="
iptables -nvL FORWARD 2>/dev/null | sed -n '1,10p'

if [ "$UP5_OK" = "1" ]; then
    SRC5=$(ifconfig apcli0 2>/dev/null | awk '/inet addr/ {print $2}' | sed 's/addr://')
    echo "src5=$SRC5 gw5=$GW5"
    [ -n "$SRC5" ] && [ -n "$GW5" ] && ping -c 2 -T 1 -I "$SRC5" "$GW5"
fi
if [ "$UP24_OK" = "1" ]; then
    SRC24=$(ifconfig apclii0 2>/dev/null | awk '/inet addr/ {print $2}' | sed 's/addr://')
    echo "src24=$SRC24 gw24=$GW24"
    [ -n "$SRC24" ] && [ -n "$GW24" ] && ping -c 2 -T 1 -I "$SRC24" "$GW24"
fi

# 9. Auto-reconnect & dual-uplink failover watchdog (background, RAM only).
if [ -f /tmp/f680_watchdog.pid ]; then
    OLD_WD_PID=$(cat /tmp/f680_watchdog.pid 2>/dev/null)
    [ -n "$OLD_WD_PID" ] && kill "$OLD_WD_PID" 2>/dev/null
fi

(
    trap - EXIT INT TERM
    f=""
    while :; do
        sleep 20
        ok5=0
        ok24=0
        fail_reason=""

        if [ "$UP5_OK" = "1" ]; then
            ok5=1
            if [ "$UP_AUTH" = "wpa2-eap" ]; then
                if ! /userconfig/eap_ttls --verify-kmem 2>/dev/null | grep -q '0x00004001'; then
                    ok5=0; fail_reason="5g_kmem"
                fi
            fi
            if [ "$ok5" = "1" ]; then
                S5=$(ifconfig apcli0 2>/dev/null | awk '/inet addr/ {print $2}' | sed 's/addr://')
                if [ -z "$S5" ]; then
                    ok5=0; fail_reason="5g_no_ip"
                elif [ -n "$GW5" ] && ! ping -c 2 -T 2 -I "$S5" "$GW5" >/dev/null 2>&1; then
                    ok5=0; fail_reason="5g_ping:$GW5"
                fi
            fi
        fi

        if [ "$UP24_OK" = "1" ]; then
            ok24=1
            S24=$(ifconfig apclii0 2>/dev/null | awk '/inet addr/ {print $2}' | sed 's/addr://')
            if [ -z "$S24" ]; then
                ok24=0; fail_reason="${fail_reason} 24g_no_ip"
            elif ! iwconfig apclii0 2>/dev/null | grep -q 'Access Point: [0-9A-Fa-f][0-9A-Fa-f]:'; then
                ok24=0; fail_reason="${fail_reason} 24g_l2"
            elif [ -n "$GW24" ] && ! ping -c 2 -T 2 -I "$S24" "$GW24" >/dev/null 2>&1; then
                ok24=0; fail_reason="${fail_reason} 24g_ping:$GW24"
            fi
        fi

        # Instant failover when running dual-uplink: suspend F680_DUAL split and
        # pin all traffic to the surviving radio; re-enable split when both return.
        if [ "$UP_BAND" = "both" ]; then
            if [ "$ok5" = "1" ] && [ "$ok24" = "0" ] && [ -n "$GW5" ]; then
                clear_dual_mangle
                ip route replace default via "$GW5" dev apcli0 2>/dev/null
            elif [ "$ok24" = "1" ] && [ "$ok5" = "0" ] && [ -n "$GW24" ]; then
                clear_dual_mangle
                ip route replace default via "$GW24" dev apclii0 2>/dev/null
            elif [ "$ok5" = "1" ] && [ "$ok24" = "1" ] && [ -n "$GW5" ] && [ -n "$GW24" ]; then
                iptables -t mangle -C PREROUTING -i br0 -j F680_DUAL 2>/dev/null || apply_dual_mangle
            fi
        fi

        ok=1
        if [ "$UP5_OK" = "1" ] && [ "$ok5" != "1" ]; then ok=0; fi
        if [ "$UP24_OK" = "1" ] && [ "$ok24" != "1" ]; then ok=0; fi

        if [ "$ok" = "1" ]; then
            f=""
            if [ "$SS_ENABLE" = "1" ] && [ -x /userconfig/ss-redir ] && [ -n "$SS_SERVER" ] && [ -f /userconfig/ss_pass ]; then
                NEED_SS_RESTART=0
                KRSS=0
                SRSS=0
                if [ "$KCP_ACTIVE" = "1" ]; then
                    KPID=$(ps 2>/dev/null | awk '/kcptun-client/ && !/awk/ {print $1; exit}')
                    if [ -z "$KPID" ]; then
                        echo "$(date): kcptun-client died; restarting ss stack in place" >> /tmp/f680_watchdog.log
                        NEED_SS_RESTART=1
                    else
                        KRSS=$(awk '/^VmRSS:/ {print $2; exit}' "/proc/${KPID}/status" 2>/dev/null)
                        [ -n "$KRSS" ] || KRSS=0
                        if [ "$KRSS" -gt 18000 ]; then
                            echo "$(date): kcptun-client RSS ${KRSS}KB > 18000KB; restarting ss stack in place" >> /tmp/f680_watchdog.log
                            NEED_SS_RESTART=1
                        fi
                    fi
                fi
                if [ "$NEED_SS_RESTART" = "0" ]; then
                    SPID=$(ps 2>/dev/null | awk '/ss-redir/ && !/awk/ {print $1; exit}')
                    if [ -z "$SPID" ]; then
                        echo "$(date): ss-redir died; restarting ss stack in place" >> /tmp/f680_watchdog.log
                        NEED_SS_RESTART=1
                    else
                        SRSS=$(awk '/^VmRSS:/ {print $2; exit}' "/proc/${SPID}/status" 2>/dev/null)
                        [ -n "$SRSS" ] || SRSS=0
                        if [ "$SRSS" -gt 12000 ]; then
                            echo "$(date): ss-redir RSS ${SRSS}KB > 12000KB; restarting ss stack in place" >> /tmp/f680_watchdog.log
                            NEED_SS_RESTART=1
                        fi
                    fi
                fi
                if [ "$NEED_SS_RESTART" = "0" ]; then
                    TOTRSS=$(awk -v a="$KRSS" -v b="$SRSS" 'BEGIN{print a+b}')
                    MEMAVAIL=$(awk '/^(MemFree|Buffers|Cached):/ {s+=$2} END {print s+0}' /proc/meminfo 2>/dev/null)
                    if [ -n "$TOTRSS" ] && [ "$TOTRSS" -gt 24000 ]; then
                        echo "$(date): combined RSS ${TOTRSS}KB > 24000KB; restarting ss stack in place" >> /tmp/f680_watchdog.log
                        NEED_SS_RESTART=1
                    elif [ -n "$MEMAVAIL" ] && [ "$MEMAVAIL" -lt 6000 ]; then
                        echo "$(date): router MemAvail ${MEMAVAIL}KB < 6000KB; restarting ss stack in place" >> /tmp/f680_watchdog.log
                        NEED_SS_RESTART=1
                    fi
                fi
                if [ "$NEED_SS_RESTART" = "1" ]; then
                    start_ss_stack >> /tmp/f680_watchdog.log 2>&1
                fi
            fi
        else
            f="${f}x"
            echo "$(date): health check failed ($f reason=$fail_reason)" >> /tmp/f680_watchdog.log
            if [ "$f" = "xxx" ]; then
                f=""
                # In dual-uplink mode, if one radio is still healthy, reconnect ONLY
                # the dropped radio so traffic on the surviving band is not interrupted.
                if [ "$UP_BAND" = "both" ] && [ "$ok5" = "1" ] && [ "$ok24" = "0" ]; then
                    echo "$(date): 2.4G failed while 5G healthy; reconnecting apclii0 only" >> /tmp/f680_watchdog.log
                    if bring_up_24g >> /tmp/f680_watchdog.log 2>&1; then
                        GW24=$(awk -F'"' '/^LAST_GATEWAY=/{print $2; exit}' /userconfig/last_lease_24g 2>/dev/null)
                        IP24=$(awk -F'"' '/^LAST_IP=/{print $2; exit}' /userconfig/last_lease_24g 2>/dev/null)
                        setup_nat_iface apclii0
                        apply_dual_mangle
                    fi
                elif [ "$UP_BAND" = "both" ] && [ "$ok24" = "1" ] && [ "$ok5" = "0" ]; then
                    echo "$(date): 5G failed while 2.4G healthy; reconnecting apcli0 only" >> /tmp/f680_watchdog.log
                    if bring_up_5g >> /tmp/f680_watchdog.log 2>&1; then
                        GW5=$(awk -F'"' '/^LAST_GATEWAY=/{print $2; exit}' /userconfig/last_lease 2>/dev/null)
                        IP5=$(awk -F'"' '/^LAST_IP=/{print $2; exit}' /userconfig/last_lease 2>/dev/null)
                        setup_nat_iface apcli0
                        ip route replace default via "$GW5" dev apcli0 2>/dev/null
                        apply_dual_mangle
                    fi
                else
                    echo "$(date): 3 consecutive failures; reconnecting via repeater_up.sh" >> /tmp/f680_watchdog.log
                    sh /userconfig/repeater_up.sh
                fi
            fi
        fi

        if [ -f /tmp/f680_watchdog.log ]; then
            awk '{ l[NR]=$0 } END { s=NR-99; if (s<1) s=1; for (i=s; i<=NR; i++) print l[i] }' /tmp/f680_watchdog.log > /tmp/f680_watchdog.tmp 2>/dev/null
            mv /tmp/f680_watchdog.tmp /tmp/f680_watchdog.log 2>/dev/null
        fi
    done
) >/dev/null 2>&1 &

echo $! > /tmp/f680_watchdog.pid
echo "watchdog started pid=$(cat /tmp/f680_watchdog.pid)"

echo "=== repeater_up done ==="
exit 0

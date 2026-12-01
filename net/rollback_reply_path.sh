#!/bin/bash
# =============================================================================
# net/rollback_reply_path.sh — deshace net/fix_reply_path.sh.
# =============================================================================
source "$(dirname "$0")/../lib/common.sh"

docker exec "$UE_CONTAINER" sh -c "
ip rule del pref 100 2>/dev/null || true
iptables -t mangle -D PREROUTING -i $UE_TUN_IF -j CONNMARK --set-mark 0x1 2>/dev/null || true
iptables -t mangle -D PREROUTING -i eth0 -m conntrack --ctdir REPLY -j CONNMARK --restore-mark 2>/dev/null || true
"
echo "[rollback] camino de respuesta revertido en $UE_CONTAINER"

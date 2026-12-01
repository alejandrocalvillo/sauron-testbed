#!/bin/bash
# =============================================================================
# net/status.sh — comprueba de un vistazo el estado del testbed.
# Solo lee; no cambia nada.
# =============================================================================
source "$(dirname "$0")/../lib/common.sh"

ok()  { printf "  [OK]  %s\n" "$1"; }
bad() { printf "  [--]  %s\n" "$1"; }

echo "Contenedores:"
for c in "$UE_CONTAINER" "$UPF_CONTAINER"; do
    docker ps --format '{{.Names}}' | grep -qx "$c" && ok "$c en marcha" || bad "$c NO está en marcha"
done

echo "Red:"
BR=$(find_bridge)
[ -n "$BR" ] && ok "bridge N3: $BR" || bad "no hay interfaz con IP $N3_BRIDGE_GW"
ue_exec "ip -4 addr show $UE_TUN_IF" 2>/dev/null | grep -q "$UE_IP" \
    && ok "túnel $UE_TUN_IF con IP $UE_IP" || bad "túnel $UE_TUN_IF sin IP $UE_IP (¿PDU session caída?)"
sudo iptables -C DOCKER-USER -d "$UE_NET" -j ACCEPT 2>/dev/null \
    && ok "DOCKER-USER acepta $UE_NET" || bad "DOCKER-USER no acepta $UE_NET (net/docker_user_accept.sh)"
ue_exec "ip rule" 2>/dev/null | grep -q "fwmark 0x1" \
    && ok "camino de respuesta activo" || bad "camino de respuesta NO activo (net/fix_reply_path.sh)"
ue_exec "ip rule" 2>/dev/null | grep -q "$UPLINK_NET" \
    && ok "ruta de subida activa" || bad "ruta de subida no activa (opcional: net/uplink_path.sh)"

echo "Captura y supervisor:"
pgrep -f "tcpdump.*2152" >/dev/null && ok "tcpdump capturando GTP-U" || bad "no hay captura GTP-U en marcha"
screen -ls 2>/dev/null | grep -q "\.$SCREEN_NAME" && ok "supervisor en screen '$SCREEN_NAME'" || bad "supervisor parado (capture/install_supervisor.sh)"
free_k=$(df --output=avail -k "$SAURON_ROOT" 2>/dev/null | tail -1 | tr -d ' ')
[ -n "$free_k" ] && echo "  disco libre en $SAURON_ROOT: $((free_k / 1024 / 1024)) GB"

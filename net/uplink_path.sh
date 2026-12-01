#!/bin/bash
# =============================================================================
# net/uplink_path.sh — ruta de SUBIDA: tráfico que la UE envía hacia la red.
#
# Caso de uso: un generador externo (p. ej. CyberFlood) quiere que la UE sea
# la que ATACA. El generador se configura con una IP de UPLINK_NET (por
# ejemplo 192.168.200.2) y usa como gateway el host (UPLINK_GW_CIDR).
#
# Camino que se construye:
#   generador (192.168.200.x) -> host (eth0) -> nr_ue -> uesimtun0
#     -> gNB -> N3 (GTP-U) -> UPF -> red de datos -> destino
#
# En el host:
#   - se añade la IP del gateway a HOST_IF,
#   - una tabla de rutas propia (UPLINK_TABLE) envía ese tráfico a nr_ue,
#   - se acepta UPLINK_NET en la cadena DOCKER-USER (si no, docker lo descarta).
# En nr_ue:
#   - una regla de policy routing lo saca por el túnel de la UE,
#   - SNAT a UE_IP, para que el núcleo 5G lo vea como tráfico de la UE.
#
# Idempotente y solo en memoria. Deshacer: net/rollback_uplink_path.sh
# Explicación detallada: docs/03_forwarding.md
# =============================================================================
set -e
source "$(dirname "$0")/../lib/common.sh"

BR=$(find_bridge)
[ -z "$BR" ] && { echo "[uplink] no encuentro el bridge con IP $N3_BRIDGE_GW" >&2; exit 1; }
GW_IP="${UPLINK_GW_CIDR%/*}"

# --- host ---------------------------------------------------------------------
ip -4 addr show dev "$HOST_IF" | grep -q "$UPLINK_GW_CIDR" || sudo ip addr add "$UPLINK_GW_CIDR" dev "$HOST_IF"
sudo ip route replace default via "$UE_DOCKER_IP" dev "$BR" table "$UPLINK_TABLE"
ip rule show | grep -q "from $UPLINK_NET iif $HOST_IF lookup $UPLINK_TABLE" \
    || sudo ip rule add pref 90 from "$UPLINK_NET" iif "$HOST_IF" lookup "$UPLINK_TABLE"
sudo iptables -C DOCKER-USER -s "$UPLINK_NET" -j ACCEPT 2>/dev/null || sudo iptables -I DOCKER-USER 1 -s "$UPLINK_NET" -j ACCEPT
sudo iptables -C DOCKER-USER -d "$UPLINK_NET" -j ACCEPT 2>/dev/null || sudo iptables -I DOCKER-USER 1 -d "$UPLINK_NET" -j ACCEPT

# --- nr_ue (UE de UERANSIM) ---------------------------------------------------
ue_exec "ip rule show | grep -q 'from $UPLINK_NET iif eth0' || ip rule add pref 90 from $UPLINK_NET iif eth0 lookup $UE_ROUTE_TABLE"
ue_exec "iptables -t nat -C POSTROUTING -s $UPLINK_NET -o $UE_TUN_IF -j SNAT --to-source $UE_IP 2>/dev/null \
         || iptables -t nat -I POSTROUTING 1 -s $UPLINK_NET -o $UE_TUN_IF -j SNAT --to-source $UE_IP"
echo "[uplink] ruta de subida aplicada (gateway $GW_IP en $HOST_IF)"

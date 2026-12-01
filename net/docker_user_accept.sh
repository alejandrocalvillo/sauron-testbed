#!/bin/bash
# =============================================================================
# net/docker_user_accept.sh — permite el tráfico hacia/desde la red de las UEs
# en la cadena DOCKER-USER del host.
#
# Por qué: docker instala reglas de iptables que descartan el tráfico que
# llega al host desde fuera con destino a redes que no son de docker. El
# tráfico de un generador externo hacia la UE (UE_NET, 192.168.100.0/24) se
# descarta en silencio si no se acepta explícitamente en DOCKER-USER, que es
# la cadena que docker reserva para reglas del administrador.
#
# Uso:
#   net/docker_user_accept.sh          # añade las dos reglas (idempotente)
#   net/docker_user_accept.sh --undo   # las quita
# Comprobar: sudo iptables -L DOCKER-USER -v -n   (contadores > 0 con tráfico)
# =============================================================================
set -e
source "$(dirname "$0")/../lib/common.sh"

if [ "${1:-}" = "--undo" ]; then
    sudo iptables -D DOCKER-USER -d "$UE_NET" -j ACCEPT 2>/dev/null || true
    sudo iptables -D DOCKER-USER -s "$UE_NET" -j ACCEPT 2>/dev/null || true
    echo "[docker-user] reglas para $UE_NET eliminadas"
    exit 0
fi
sudo iptables -C DOCKER-USER -d "$UE_NET" -j ACCEPT 2>/dev/null || sudo iptables -I DOCKER-USER 1 -d "$UE_NET" -j ACCEPT
sudo iptables -C DOCKER-USER -s "$UE_NET" -j ACCEPT 2>/dev/null || sudo iptables -I DOCKER-USER 1 -s "$UE_NET" -j ACCEPT
echo "[docker-user] $UE_NET aceptada en DOCKER-USER"

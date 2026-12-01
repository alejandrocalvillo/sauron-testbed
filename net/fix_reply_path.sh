#!/bin/bash
# =============================================================================
# net/fix_reply_path.sh — arregla el CAMINO DE RESPUESTA en la UE (nr_ue).
#
# Problema: el tráfico que llega a la UE por el túnel 5G (interfaz uesimtun0)
# y que nr_ue reenvía a un servidor víctima (DNAT) recibe la respuesta por eth0.
# Sin este arreglo, nr_ue devuelve esa respuesta por eth0 (su ruta por defecto
# en la red docker) en lugar de por el túnel, así que la respuesta NO atraviesa
# el plano de usuario 5G y no aparece en la captura N3: solo se ve media
# conversación.
#
# Solución (routing por marca de conexión):
#   1. Toda conexión que ENTRA por uesimtun0 se marca (CONNMARK 0x1).
#   2. Los paquetes de RESPUESTA de esas conexiones que llegan por eth0
#      recuperan la marca (--restore-mark).
#   3. Una regla de policy routing envía los paquetes marcados por la tabla
#      del túnel, de modo que la respuesta vuelve por uesimtun0 -> gNB -> N3.
#
# Es idempotente (puede ejecutarse varias veces) y solo vive en memoria: se
# pierde si el contenedor nr_ue se reinicia. El supervisor lo reaplica solo.
# Deshacer: net/rollback_reply_path.sh
# Explicación detallada: docs/03_forwarding.md
# =============================================================================
set -e
source "$(dirname "$0")/../lib/common.sh"

docker exec "$UE_CONTAINER" sh -c "
set -e
# limpiar una aplicación previa (idempotencia)
ip rule del pref 100 2>/dev/null || true
iptables -t mangle -D PREROUTING -i $UE_TUN_IF -j CONNMARK --set-mark 0x1 2>/dev/null || true
iptables -t mangle -D PREROUTING -i eth0 -m conntrack --ctdir REPLY -j CONNMARK --restore-mark 2>/dev/null || true
# 1) marcar conexiones que entran por el túnel
iptables -t mangle -A PREROUTING -i $UE_TUN_IF -j CONNMARK --set-mark 0x1
# 2) las respuestas que llegan por eth0 recuperan la marca de su conexión
iptables -t mangle -A PREROUTING -i eth0 -m conntrack --ctdir REPLY -j CONNMARK --restore-mark
# 3) lo marcado se enruta por la tabla del túnel
ip rule add pref 100 fwmark 0x1 lookup $UE_ROUTE_TABLE
"
echo "[fix] camino de respuesta aplicado en $UE_CONTAINER"

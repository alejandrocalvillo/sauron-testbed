#!/bin/bash
# =============================================================================
# capture/capture_daemon.sh — captura CONTINUA del plano de usuario 5G (N3).
#
# Captura en el HOST, sobre el bridge docker que une gNB y UPF, todo el tráfico
# GTP-U (UDP 2152). Así se ve cada paquete de la UE tal y como viaja por la
# interfaz N3, encapsulado, con la carga completa (-s0).
#
# - Segmentos rotados cada ROTATE_S segundos: raw/cta_capture/n3_AAAAMMDD-HHMMSS.pcap
# - Instancia única: flock impide que dos capturas escriban a la vez.
# - -U escribe cada paquete al momento (no se pierde nada si se corta).
# - -Z baja privilegios: los ficheros quedan a nombre de SAURON_USER.
#
# Normalmente no se lanza a mano: lo mantiene vivo capture/sauron_supervisor.sh.
# =============================================================================
set -u
source "$(dirname "$0")/../lib/common.sh"

N3DIR="$SAURON_ROOT/raw/cta_capture"
mkdir -p "$N3DIR" "$SAURON_ROOT/capture"
BR=$(find_bridge)
[ -z "$BR" ] && { echo "no encuentro el bridge con IP $N3_BRIDGE_GW" >&2; exit 1; }

# manifest de arranque: deja constancia de cómo se capturó
cat > "$N3DIR/capture_manifest.json" <<EOF
{ "iface": "$BR", "filter": "$N3_FILTER", "snaplen": 0,
  "rotate_s": $ROTATE_S, "owner": "$SAURON_USER",
  "started_utc": "$(ts)", "host_epoch": $(date +%s.%N) }
EOF

# flock es el proceso padre y mantiene el cerrojo mientras tcpdump esté vivo
# shellcheck disable=SC2086
exec flock -n "$SAURON_ROOT/capture/capture.lock" \
     sudo tcpdump -i "$BR" -n -s0 -U -Z "$SAURON_USER" -G "$ROTATE_S" \
     -w "$N3DIR/n3_%Y%m%d-%H%M%S.pcap" $N3_FILTER

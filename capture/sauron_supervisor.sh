#!/bin/bash
# =============================================================================
# capture/sauron_supervisor.sh — supervisor AUTÓNOMO del testbed.
#
# Corre en una sesión screen (ver capture/install_supervisor.sh) y repite cada
# SUPERVISOR_PERIOD_S segundos:
#   1. Reaplica los arreglos de red si se han perdido (p. ej. tras reiniciar nr_ue).
#   2. Relanza la captura N3 si no está viva.
#   3. Lanza el etiquetado de lo que haya llegado a incoming/.
#   4. Vigila el disco (solo avisa: NUNCA borra capturas).
#   5. Deja un latido en el log cada ~30 min.
# No depende de ninguna sesión SSH: si te desconectas, todo sigue funcionando.
# Log: $SAURON_ROOT/capture/supervisor.log
# =============================================================================
source "$(dirname "$0")/../lib/common.sh"

LOG="$SAURON_ROOT/capture/supervisor.log"
mkdir -p "$SAURON_ROOT/capture" "$SAURON_ROOT/label" "$SAURON_ROOT/incoming" \
         "$SAURON_ROOT/labeled" "$SAURON_ROOT/raw/cta_capture"
log "$LOG" "supervisor START (pid $$)"

while true; do
    BR=$(find_bridge)

    # 1a) DOCKER-USER acepta la red de las UEs
    if ! sudo iptables -C DOCKER-USER -d "$UE_NET" -j ACCEPT 2>/dev/null; then
        bash "$REPO_DIR/net/docker_user_accept.sh" >/dev/null 2>&1 && log "$LOG" "DOCKER-USER reaplicado"
    fi
    # 1b) camino de respuesta en nr_ue (se pierde si nr_ue reinicia)
    if ! ue_exec "ip rule" 2>/dev/null | grep -q "fwmark 0x1"; then
        bash "$REPO_DIR/net/fix_reply_path.sh" >/dev/null 2>&1 && log "$LOG" "fix de respuesta reaplicado"
    fi
    # 1c) ruta de subida (solo si se ha activado, creando el fichero ENABLE_UPLINK)
    if [ -f "$REPO_DIR/config/ENABLE_UPLINK" ]; then
        if ! ue_exec "ip rule" 2>/dev/null | grep -q "$UPLINK_NET" \
           || ! ip -4 addr show dev "$HOST_IF" | grep -q "$UPLINK_GW_CIDR"; then
            bash "$REPO_DIR/net/uplink_path.sh" >/dev/null 2>&1 && log "$LOG" "ruta de subida reaplicada"
        fi
    fi

    # 2) captura N3 viva
    if ! pgrep -f "tcpdump.*-i ${BR}.*2152" >/dev/null 2>&1; then
        nohup bash "$REPO_DIR/capture/capture_daemon.sh" >> "$LOG" 2>&1 &
        log "$LOG" "captura (re)lanzada iface=$BR"
        sleep 2
    fi

    # 3) etiquetado automático de lo que haya en incoming/
    bash "$REPO_DIR/labeling/label_watcher.sh"

    # 4) guardia de disco
    free_k=$(df --output=avail -k "$SAURON_ROOT" 2>/dev/null | tail -1 | tr -d ' ')
    [ -n "$free_k" ] && [ "$free_k" -lt "$DISK_MIN_KB" ] && log "$LOG" "ALERTA: poco disco libre (${free_k} KB)"

    # 5) latido
    case "$(date +%M)" in 00|30) log "$LOG" "heartbeat (captura y watcher vivos)";; esac
    sleep "$SUPERVISOR_PERIOD_S"
done

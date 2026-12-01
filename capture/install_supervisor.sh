#!/bin/bash
# =============================================================================
# capture/install_supervisor.sh — (re)arranca el sistema autónomo de captura y
# etiquetado en una sesión screen llamada SCREEN_NAME.
#
# Ejecútalo:
#   - la primera vez, tras configurar config/testbed.env;
#   - después de cada reinicio de la máquina (screen no sobrevive a un reinicio).
# Ver el supervisor:    screen -r sauron      (salir sin pararlo: Ctrl-a d)
# Parar el supervisor:  screen -S sauron -X quit   (la captura sigue hasta que
#                       mates tcpdump; el supervisor la relanzaría al volver)
# =============================================================================
set -e
source "$(dirname "$0")/../lib/common.sh"

mkdir -p "$SAURON_ROOT/incoming" "$SAURON_ROOT/labeled" "$SAURON_ROOT/raw/cta_capture" \
         "$SAURON_ROOT/capture" "$SAURON_ROOT/label"
chmod +x "$REPO_DIR"/net/*.sh "$REPO_DIR"/capture/*.sh "$REPO_DIR"/labeling/*.sh "$REPO_DIR"/generators/*.sh

# Parar un supervisor previo. Ojo: NO usar "pkill -f", que puede coincidir con
# la propia línea de la sesión SSH y cortarla.
screen -S "$SCREEN_NAME" -X quit 2>/dev/null || true
sleep 1
screen -S "$SCREEN_NAME" -dm bash "$REPO_DIR/capture/sauron_supervisor.sh"
sleep 5

echo "=== supervisor ==="; screen -ls | grep -o "[0-9]*\.$SCREEN_NAME" || echo "(no arrancó)"
echo "=== captura ===";    pgrep -af "tcpdump.*2152" || echo "(aún no detectada; espera un ciclo)"
echo "=== estado ===";     bash "$REPO_DIR/net/status.sh"
echo "=== log ===";        tail -4 "$SAURON_ROOT/capture/supervisor.log" 2>/dev/null

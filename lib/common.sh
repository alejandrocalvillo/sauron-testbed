#!/bin/bash
# =============================================================================
# lib/common.sh — utilidades comunes de todos los scripts de shell.
#
# Uso (desde cualquier script del repositorio):
#     source "$(dirname "$0")/../lib/common.sh"
#
# Hace tres cosas:
#   1. Localiza la raíz del repositorio (REPO_DIR).
#   2. Carga la configuración: config/testbed.env si existe; si no, el ejemplo.
#   3. Define funciones auxiliares (log, find_bridge, ue_exec...).
# =============================================================================
export PATH=/usr/sbin:/usr/bin:/sbin:/bin:$PATH

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export REPO_DIR

if [ -f "$REPO_DIR/config/testbed.env" ]; then
    # shellcheck disable=SC1091
    source "$REPO_DIR/config/testbed.env"
else
    echo "[aviso] no existe config/testbed.env; uso config/testbed.env.example" >&2
    # shellcheck disable=SC1091
    source "$REPO_DIR/config/testbed.env.example"
fi

# Fecha/hora UTC en formato ISO 8601 (para los logs).
ts() { date -u +%FT%TZ; }

# log <fichero> <mensaje...> : añade una línea con marca de tiempo.
log() { local f="$1"; shift; echo "$(ts) $*" >> "$f"; }

# Nombre de la interfaz bridge docker por la que viaja N3 (gNB <-> UPF).
# Se busca la interfaz del host que tiene la IP N3_BRIDGE_GW.
find_bridge() {
    ip -o -4 addr show | awk -v gw="$N3_BRIDGE_GW" '$4 ~ "^"gw"/" {print $2; exit}'
}

# Ejecuta un comando dentro del contenedor de la UE.
ue_exec() { docker exec "$UE_CONTAINER" sh -c "$1"; }

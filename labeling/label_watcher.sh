#!/bin/bash
# =============================================================================
# labeling/label_watcher.sh — detecta runs nuevos y lanza el etiquetado.
#
# Recorre $SAURON_ROOT/incoming/<run>/. Cada carpeta que contenga un informe
# CSV del generador (report*.csv o cualquier *.csv) se etiqueta contra la
# captura continua de raw/cta_capture/. El resultado va a labeled/<run>/.
#
# Ficheros opcionales en incoming/<run>/:
#   tactic.txt   línea 1 = táctica MITRE ATT&CK, línea 2 = técnica (se aplica a todo el run)
#   mitre.csv    mapeo scenario_id -> mitre_tactic, mitre_technique
#   scenpcaps/   pcaps por escenario exportados del generador (verificación)
#
# Es idempotente: si el run ya se etiquetó y nada ha cambiado, no hace nada.
# Lo llama el supervisor en cada ciclo; también se puede ejecutar a mano.
# Log: $SAURON_ROOT/label/watcher.log
# =============================================================================
source "$(dirname "$0")/../lib/common.sh"

IN="$SAURON_ROOT/incoming"; OUTB="$SAURON_ROOT/labeled"; CAP="$SAURON_ROOT/raw/cta_capture"
LOG="$SAURON_ROOT/label/watcher.log"
mkdir -p "$SAURON_ROOT/label" "$IN" "$OUTB"
export UE_IP UE_ALIASES   # los lee el etiquetador de Python
shopt -s nullglob

for d in "$IN"/*/; do
    run=$(basename "$d")
    # glob explícito: con nullglob, un "ls" sin argumentos listaría el directorio actual
    cands=( "$d"report*.csv "$d"*.csv ); csv="${cands[0]:-}"
    [ -z "$csv" ] && continue
    out="$OUTB/$run"

    # atajo: ya etiquetado y sin cambios en el CSV, tactic.txt ni mitre.csv
    if [ -f "$out/.done" ] && [ "$out/.done" -nt "$csv" ] \
       && { [ ! -f "${d}tactic.txt" ] || [ "$out/.done" -nt "${d}tactic.txt" ]; } \
       && { [ ! -f "${d}mitre.csv" ]  || [ "$out/.done" -nt "${d}mitre.csv" ]; }; then
        continue
    fi

    args=( --csv "$csv" --pcap "$CAP" --out "$out" )
    [ -d "${d}scenpcaps" ] && args+=( --scenpcaps "${d}scenpcaps" )
    [ -f "${d}mitre.csv" ] && args+=( --mitre "${d}mitre.csv" )
    if [ -f "${d}tactic.txt" ]; then
        t1=$(sed -n 1p "${d}tactic.txt" | tr -d '\r'); t2=$(sed -n 2p "${d}tactic.txt" | tr -d '\r')
        [ -n "$t1" ] && args+=( --tactic "$t1" )
        [ -n "$t2" ] && args+=( --technique "$t2" )
    fi

    # runs nuevos -> label_big.py (por segmentos, escala a GB).
    # runs ya etiquetados antes con label_run.py se quedan con él.
    LBL="$REPO_DIR/labeling/label_big.py"
    [ -f "$out/.done" ] && ! grep -q '"segments"' "$out/.done" 2>/dev/null && LBL="$REPO_DIR/labeling/label_run.py"

    new=0; [ ! -f "$out/.done" ] && new=1
    python3 "$LBL" "${args[@]}" >> "$LOG" 2>&1
    rc=$?
    if [ "$new" = 1 ]; then
        if [ "$rc" = 0 ]; then log "$LOG" "etiquetado inicial de $run (rc=0)"
        else log "$LOG" "ERROR etiquetando $run (rc=$rc)"; fi
    fi
done

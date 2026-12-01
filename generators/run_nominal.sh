#!/bin/bash
# run_nominal.sh — clase NOMINAL para el corpus SAURON (TCOM).
# Genera trafico de navegacion realista (HTTP/HTTPS GET con think-times de cola
# pesada, N usuarios concurrentes) contra la UE (TARGET_IP) a traves del data-path
# 5G, capturado en N3 (GTP-U) y PDU en el UPF. Testbed de laboratorio aislado.
# Uso:  screen -S nominal -dm bash run_nominal.sh   (o directamente)
set -u

source "$(dirname "$0")/../lib/common.sh"
TARGET="$TARGET_IP"
N_RUNS=${N_RUNS:-5}
DUR=${DUR:-180}            # s por run (360 bins @ 0.5s)
WORKERS=${WORKERS:-5}      # usuarios concurrentes (ligera realista: 4-6)
MARGIN=${MARGIN:-5}        # s de margen tras parar generadores antes de parar tcpdump
# think-time Pareto: xm=0.5, alpha=1.5 -> media 1.5s, cola pesada, cap 20s
XM=0.5; ALPHA=1.5; TT_CAP=20

BASE="$SAURON_ROOT/raw"
LOG="$SAURON_ROOT"/nominal_$(date +%Y%m%d_%H%M%S).log
exec > >(tee -a "$LOG") 2>&1
echo "[*] run_nominal START $(date -u +%FT%TZ)  target=$TARGET runs=$N_RUNS dur=${DUR}s workers=$WORKERS"

# un "usuario": GET en bucle hasta END con think-time de cola pesada
worker() {
  local id=$1 end=$2 n=0
  while [ "$(date +%s)" -lt "$end" ]; do
    if [ $((RANDOM % 10)) -lt 7 ]; then proto=https; else proto=http; fi
    curl -k -s -o /dev/null --max-time 10 "$proto://$TARGET/?u=$id&r=$RANDOM" 2>/dev/null
    n=$((n+1))
    tt=$(awk -v s=$RANDOM$id -v xm=$XM -v a=$ALPHA -v cap=$TT_CAP \
         'BEGIN{srand(s); t=xm/(rand()^(1/a)); if(t>cap)t=cap; printf "%.3f", t}')
    sleep "$tt"
  done
}

for k in $(seq 1 "$N_RUNS"); do
  TS=$(date +%Y-%m-%d)
  RUN="$BASE/${TS}_nominal_light_r${k}"
  mkdir -p "$RUN"
  echo "[*] --- RUN $k/$N_RUNS -> $RUN ---"

  # capturas (docker exec -d DIRECTO, sin sh -c: evita que tcpdump muera)
  docker exec "$UPF_CONTAINER" pkill tcpdump 2>/dev/null; sleep 1
  docker exec "$UPF_CONTAINER" rm -f /tmp/nom_n3.pcap /tmp/nom_pdu.pcap
  docker exec -d "$UPF_CONTAINER" tcpdump -i $UPF_N3_IF   -s0 -B 65536 -w /tmp/nom_n3.pcap  udp port 2152
  docker exec -d "$UPF_CONTAINER" tcpdump -i $UPF_PDU_IF -s0 -B 65536 -w /tmp/nom_pdu.pcap
  sleep 1
  ncap=$(docker exec "$UPF_CONTAINER" sh -c 'ps aux | grep -c [t]cpdump')
  echo "[*]   tcpdump activos: $ncap (esperado 2)"

  T_START=$(date +%s.%N)
  END=$(( $(date +%s) + DUR ))
  # lanzar usuarios
  pids=""
  for w in $(seq 1 "$WORKERS"); do worker "$w" "$END" & pids="$pids $!"; done
  # esperar a que termine la ventana
  for p in $pids; do wait "$p"; done
  T_END=$(date +%s.%N)

  sleep "$MARGIN"
  docker exec "$UPF_CONTAINER" pkill tcpdump; sleep 2
  docker cp "$UPF_CONTAINER":/tmp/nom_n3.pcap  "$RUN/N3.pcap"
  docker cp "$UPF_CONTAINER":/tmp/nom_pdu.pcap "$RUN/pdu.pcap"
  docker exec "$UPF_CONTAINER" rm -f /tmp/nom_n3.pcap /tmp/nom_pdu.pcap

  # conteos
  tot=$(tshark -r "$RUN/N3.pcap" -Y gtp 2>/dev/null | wc -l)
  s2c=$(tshark -r "$RUN/N3.pcap" -Y gtp -T fields -e ip.src_host 2>/dev/null \
        | awk '{n=split($1,a,","); print a[n]}' | grep -c "^$UE_IP$")
  c2s=$((tot - s2c))
  pdu=$(tshark -r "$RUN/pdu.pcap" 2>/dev/null | wc -l)
  sha_n3=$(sha256sum "$RUN/N3.pcap" | cut -d" " -f1)
  sha_pdu=$(sha256sum "$RUN/pdu.pcap" | cut -d" " -f1)

  # manifest JSON
  cat > "$RUN/manifest.json" <<EOF
{
  "run_id": "${TS}_nominal_light_r${k}",
  "class": "nominal",
  "generator": "run_nominal.sh (curl HTTP/HTTPS, Pareto think-time xm=$XM alpha=$ALPHA cap=${TT_CAP}s)",
  "target": "$TARGET",
  "workers": $WORKERS,
  "duration_s": $DUR,
  "t_start_epoch": $T_START,
  "t_end_epoch": $T_END,
  "n3_frames_gtp": $tot,
  "n3_c2s": $c2s,
  "n3_s2c": $s2c,
  "pdu_frames": $pdu,
  "pcap_n3": "N3.pcap",
  "pcap_pdu": "pdu.pcap",
  "sha256_n3": "$sha_n3",
  "sha256_pdu": "$sha_pdu"
}
EOF
  echo "[*]   RUN $k: N3 total=$tot (c2s=$c2s s2c=$s2c) pdu=$pdu  -> manifest OK"
done

echo "[*] run_nominal DONE $(date -u +%FT%TZ)"
echo "[*] resumen:"
for k in $(seq 1 "$N_RUNS"); do
  f="$BASE/$(date +%Y-%m-%d)_nominal_light_r${k}/manifest.json"
  [ -f "$f" ] && grep -E 'run_id|n3_frames_gtp|n3_c2s|n3_s2c|pdu_frames' "$f" | tr -d ' ,"' | paste -sd' '
done
echo "__NOMINAL_COMPLETE__"

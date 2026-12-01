#!/bin/bash
# SAURON flood grid: labeled adversarial corpus for the TCOM extension.
# Each run = one (type,rate,rep) cell, 180 s, captured at N3 (GTP-U) and PDU (UPF).
# Isolated lab testbed only (the UE forwards to the victim server via DNAT). Runs in screen.
set -u
source "$(dirname "$0")/../lib/common.sh"
TARGET="$TARGET_IP"
DUR=180
CORPUS="$SAURON_ROOT"
STAMP="$(date +%Y-%m-%d)"
BASE="$CORPUS/raw"
IDX="$CORPUS/raw/${STAMP}_grid_index.csv"
MASTERLOG="$CORPUS/raw/${STAMP}_grid.log"
exec > >(tee -a "$MASTERLOG") 2>&1

# -i microseconds per rate
declare -A IVAL=( [200]="u5000" [1000]="u1000" [10000]="u100" )

# cell spec: label|type|hping_opts|port|rate|reps|match_filter
# match_filter is the tshark Y expression counting the attack packets at N3
CELLS=(
  "syn443|SYN|-S --rand-source|443|200|3|gtp && tcp.flags.syn==1 && tcp.dstport==443"
  "syn443|SYN|-S --rand-source|443|1000|5|gtp && tcp.flags.syn==1 && tcp.dstport==443"
  "syn443|SYN|-S --rand-source|443|10000|3|gtp && tcp.flags.syn==1 && tcp.dstport==443"
  "syn80|SYN|-S --rand-source|80|200|3|gtp && tcp.flags.syn==1 && tcp.dstport==80"
  "syn80|SYN|-S --rand-source|80|1000|3|gtp && tcp.flags.syn==1 && tcp.dstport==80"
  "syn80|SYN|-S --rand-source|80|10000|3|gtp && tcp.flags.syn==1 && tcp.dstport==80"
  "syn22|SYN|-S --rand-source|22|1000|3|gtp && tcp.flags.syn==1 && tcp.dstport==22"
  "udp53|UDP|--udp --rand-source|53|200|3|gtp && udp.dstport==53"
  "udp53|UDP|--udp --rand-source|53|1000|5|gtp && udp.dstport==53"
  "udp53|UDP|--udp --rand-source|53|10000|3|gtp && udp.dstport==53"
  "ack443|ACK|-A --rand-source|443|1000|3|gtp && tcp.flags.ack==1 && tcp.dstport==443"
  "icmp|ICMP|-1 --rand-source|0|1000|3|gtp && icmp"
  "synfix443|SYNFIX|-S|443|1000|3|gtp && tcp.flags.syn==1 && tcp.dstport==443"
)

echo "=== flood grid start $(date -u +%FT%TZ) ==="
echo "run_id,type,port,rate_pps,rep,sent,n3_total,n3_match,pdu_total,t_start,t_end,n3_pcap" > "$IDX"

total=0
for spec in "${CELLS[@]}"; do IFS='|' read -r label typ opts port rate reps filt <<<"$spec"; total=$((total+reps)); done
echo "planned runs: $total  (~$(( total*(DUR+12)/60 )) min)"

done_n=0
for spec in "${CELLS[@]}"; do
  IFS='|' read -r label typ opts port rate reps filt <<<"$spec"
  ival="${IVAL[$rate]}"; cnt=$(( rate * DUR ))
  for rep in $(seq 1 "$reps"); do
    done_n=$((done_n+1))
    run_id="${STAMP}_${label}_${rate}pps_r${rep}"
    out="$BASE/$run_id"; mkdir -p "$out"
    n3="$out/N3.pcap"; pdu="$out/pdu.pcap"; man="$out/manifest.json"
    echo "--- [$done_n/$total] $run_id  $(date -u +%FT%TZ) ---"
    docker exec -d "$UPF_CONTAINER" sh -c "tcpdump -i $UPF_N3_IF -s0 -B 65536 'udp port 2152' -w /tmp/n3.pcap 2>/dev/null"
    docker exec -d "$UPF_CONTAINER" sh -c "tcpdump -i $UPF_PDU_IF -s0 -B 65536 -w /tmp/pdu.pcap 2>/dev/null"
    sleep 2
    t0=$(date +%s.%N)
    if [ "$port" = "0" ]; then
      sent=$(sudo hping3 $opts -i $ival -c $cnt $TARGET 2>&1 | grep -oE '[0-9]+ packets transmitted' | grep -oE '^[0-9]+')
    else
      sent=$(sudo hping3 $opts -p $port -i $ival -c $cnt $TARGET 2>&1 | grep -oE '[0-9]+ packets transmitted' | grep -oE '^[0-9]+')
    fi
    t1=$(date +%s.%N)
    sleep 3
    docker exec "$UPF_CONTAINER" pkill tcpdump 2>/dev/null; sleep 2
    docker cp "$UPF_CONTAINER":/tmp/n3.pcap "$n3" 2>/dev/null
    docker cp "$UPF_CONTAINER":/tmp/pdu.pcap "$pdu" 2>/dev/null
    docker exec "$UPF_CONTAINER" rm -f /tmp/n3.pcap /tmp/pdu.pcap 2>/dev/null
    n3tot=$(tshark -r "$n3" 2>/dev/null | wc -l)
    n3m=$(tshark -r "$n3" -Y "$filt" 2>/dev/null | wc -l)
    pdutot=$(tshark -r "$pdu" 2>/dev/null | wc -l)
    sh256=$(sha256sum "$n3" | cut -d' ' -f1)
    cat > "$man" <<JSON
{"run_id":"$run_id","type":"$typ","generator":"hping3 $opts -p $port -i $ival -c $cnt","target":"$TARGET","port":$port,"rate_pps":$rate,"rep":$rep,"duration_s":$DUR,"sent":"${sent:-NA}","n3_total":$n3tot,"n3_match":$n3m,"pdu_total":$pdutot,"t_start_epoch":$t0,"t_end_epoch":$t1,"n3_sha256":"$sh256"}
JSON
    echo "$run_id,$typ,$port,$rate,$rep,${sent:-NA},$n3tot,$n3m,$pdutot,$t0,$t1,$n3" >> "$IDX"
    echo "  sent=${sent:-NA} n3_total=$n3tot n3_match=$n3m pdu=$pdutot"
    sleep 3
  done
done
echo "=== flood grid done $(date -u +%FT%TZ) ==="
echo "index: $IDX"; cat "$IDX"

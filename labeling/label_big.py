#!/usr/bin/env python3
"""label_big.py — etiquetado por SEGMENTOS para runs grandes (GB de N3).

Misma lógica de etiquetado que label_run.py (se importan extract/load_scenarios/
align: dirección por UE, orientación UE-servidor y UE-cliente, 5-tupla +
3-tupla+ventana), pero sin unir la captura en un único pcap:
  * recorre los segmentos n3_*.pcap que solapan la ventana del run (capinfos),
  * etiqueta cada segmento por separado (memoria acotada),
  * escribe el índice por paquete comprimido (labeled_dataset.csv.gz),
  * parte cada segmento por escenario en streaming (lector pcap propio) y
    añade a by_scenario/<...>.pcap.gz (gzip multi-miembro, legible por
    Wireshark/tshark/capinfos),
  * agrega estadísticas por escenario (aggregate.csv + manifest.csv).
Los pcaps crudos NO se modifican ni se borran.
"""
import argparse, gzip, hashlib, json, re, struct, subprocess, sys
from datetime import datetime, timezone
from pathlib import Path
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
import label_run as LR  # extract, load_scenarios, align

def seg_times(f):
    out = subprocess.run(["capinfos", "-a", "-e", "-T", "-r", "-S", str(f)],
                         capture_output=True, text=True).stdout.strip().split("\t")
    try:
        return float(out[-2]), float(out[-1])
    except Exception:
        return None, None

def safe(s, n=60):
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", str(s)).strip("_")
    return s[:n] or "na"

def iter_pcap(path):
    """Generador (frame_number, header_bytes, data_bytes, global_header)."""
    with open(path, "rb") as fh:
        gh = fh.read(24)
        magic = gh[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            fmt = "<IIII"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            fmt = ">IIII"
        else:
            raise ValueError(f"no es pcap clásico: {path}")
        n = 0
        while True:
            h = fh.read(16)
            if len(h) < 16:
                break
            incl = struct.unpack(fmt, h)[2]
            d = fh.read(incl)
            n += 1
            yield n, h, d, gh

LCOLS = ["scenario","scenario_id","category","cve","sha256","ts_utc","status","mitre_tactic","mitre_technique"]

def fill_fragments(p, max_gap=64):
    """Fragmentos IP interiores sin escenario heredan la etiqueta de la trama
    (posterior y cercana) con el mismo (src, dst, ip.id) que sí la tiene: es la
    que tshark reensambla y donde aparecen los puertos."""
    if "is_frag" not in p or "ip_id" not in p:
        return p, 0
    k = p["isrc"].astype(str) + "|" + p["idst"].astype(str) + "|" + p["ip_id"].astype(str)
    lab = p["scenario_id"].notna()
    tgt = (~lab) & p["is_frag"].fillna(False).astype(bool)
    if not tgt.any() or not lab.any():
        return p, 0
    cols = [c for c in LCOLS + ["is_c2s","is_s2c","client_ip","client_port","server_ip","server_port","confidence"] if c in p]
    L = pd.DataFrame({"_k": k[tgt], "frame_number": p.loc[tgt, "frame_number"].astype("int64"), "_row": p.index[tgt]})
    R = p.loc[lab, cols].assign(_k=k[lab], frame_number=p.loc[lab, "frame_number"].astype("int64"))
    L = L.sort_values("frame_number"); R = R.sort_values("frame_number")
    m = pd.merge_asof(L, R, on="frame_number", by="_k", direction="forward", tolerance=max_gap)
    m = m[m["scenario_id"].notna()]
    if len(m):
        ix = m["_row"].to_numpy()
        for c in cols:
            p.loc[ix, c] = m[c].to_numpy()
        p.loc[ix, "match_method"] = "fragment"
    return p, len(m)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", required=True); ap.add_argument("--pcap", required=True)
    ap.add_argument("--out", required=True); ap.add_argument("--mitre", default=None)
    ap.add_argument("--scenpcaps", default=None, help="(aceptado por compatibilidad con el watcher; no se usa)")
    ap.add_argument("--ue-ip", default=LR.UE_IP_REAL)
    ap.add_argument("--tactic", default=None); ap.add_argument("--technique", default=None)
    ap.add_argument("--window-sec", type=int, default=120)
    ap.add_argument("--pad-sec", type=int, default=600, help="margen tras el último escenario")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    bys = out / "by_scenario"; bys.mkdir(exist_ok=True)

    sc = LR.load_scenarios(a.csv, a.mitre)
    if a.tactic: sc["mitre_tactic"] = a.tactic
    if a.technique: sc["mitre_technique"] = a.technique
    t0 = sc["ts_utc"].min().timestamp() - a.window_sec
    t1 = sc["ts_utc"].max().timestamp() + a.pad_sec

    segs = []
    for f in sorted(Path(a.pcap).glob("n3_*.pcap")):
        s0, s1 = seg_times(f)
        if s0 is None: continue
        if s1 >= t0 and s0 <= t1: segs.append(f)
    if not segs: sys.exit("no hay segmentos en la ventana del run")

    h = hashlib.sha256()
    h.update(Path(a.csv).read_bytes()); h.update(str(a.tactic).encode()); h.update(str(a.technique).encode())
    for f in segs: h.update(f.name.encode()); h.update(str(f.stat().st_size).encode())
    sig = h.hexdigest()
    done = out / ".done"
    if done.exists() and not a.force and json.loads(done.read_text()).get("sha256") == sig:
        print("[=] sin cambios; nada que hacer", file=sys.stderr); return
    if a.force or not done.exists():
        for g in bys.glob("*.pcap.gz"): g.unlink()

    print(f"[*] escenarios CSV={len(sc)} | segmentos en ventana={len(segs)}", file=sys.stderr)
    idx_path = out / "labeled_dataset.csv.gz"
    first = True
    fname = {}  # scenario_id -> nombre de fichero
    agg_parts = []
    tot = lab_n = 0
    with gzip.open(idx_path, "wt", newline="") as idx:
        for k, seg in enumerate(segs, 1):
            fr = LR.extract(seg, a.ue_ip)
            if fr is None or fr.empty: continue
            p = LR.align(fr, sc, a.window_sec)
            p, nfr = fill_fragments(p)
            for c in ("is_c2s", "is_s2c"):
                p[c] = p[c].astype(str).str.lower() == "true"
            p = p.drop(columns=[c for c in ("isrc", "idst") if c in p])
            p.insert(0, "segment", seg.name)
            p.to_csv(idx, index=False, header=first); first = False
            tot += len(p); m = p["scenario_id"].notna(); lab_n += int(m.sum())
            # nombre de fichero por escenario
            for _, r in p[m].drop_duplicates("scenario_id").iterrows():
                sid = r["scenario_id"]
                if sid not in fname:
                    tac = safe(r.get("mitre_tactic") if pd.notna(r.get("mitre_tactic")) else "NA", 40)
                    fname[sid] = f"{tac}__{safe(sid,40)}__{safe(r['cve'],20)}__{safe(r['category'],20)}__{safe(r['scenario'],60)}.pcap.gz"
            # mapa frame -> fichero
            fmap = dict(zip(p.loc[m, "frame_number"].astype(int), p.loc[m, "scenario_id"].map(fname)))
            # partir el segmento en streaming
            bufs = {}; gh = None
            for n, hh, dd, g in iter_pcap(seg):
                gh = g
                key = fmap.get(n, "_unmatched.pcap.gz")
                bufs.setdefault(key, []).append(hh + dd)
            for key, recs in bufs.items():
                path = bys / key
                new = not path.exists()
                with gzip.open(path, "ab", compresslevel=6) as z:
                    if new: z.write(gh)
                    z.write(b"".join(recs))
            # estadísticas parciales por escenario
            q = p[m]
            if len(q):
                agg_parts.append(q.groupby("scenario_id").agg(
                    scenario=("scenario", "first"), category=("category", "first"), cve=("cve", "first"),
                    mitre_tactic=("mitre_tactic", "first"), mitre_technique=("mitre_technique", "first"),
                    server_port=("server_port", "first"), n_packets=("frame_len", "count"),
                    n_c2s=("is_c2s", "sum"), n_s2c=("is_s2c", "sum"), total_bytes=("frame_len", "sum"),
                    first_pkt=("timestamp", "min"), last_pkt=("timestamp", "max"),
                    n_up=("match_method", lambda s: int(s.astype(str).str.endswith("_up").sum())),
                    n_high=("confidence", lambda s: int((s == "high").sum()))).reset_index())
            print(f"[{k}/{len(segs)}] {seg.name}: {len(p)} tramas, {int(m.sum())} etiquetadas", file=sys.stderr)

    A = pd.concat(agg_parts) if agg_parts else pd.DataFrame()
    if len(A):
        A = A.groupby("scenario_id").agg(
            scenario=("scenario", "first"), category=("category", "first"), cve=("cve", "first"),
            mitre_tactic=("mitre_tactic", "first"), mitre_technique=("mitre_technique", "first"),
            server_port=("server_port", "first"), n_packets=("n_packets", "sum"), n_c2s=("n_c2s", "sum"),
            n_s2c=("n_s2c", "sum"), total_bytes=("total_bytes", "sum"), first_pkt=("first_pkt", "min"),
            last_pkt=("last_pkt", "max"), n_up=("n_up", "sum"), n_high=("n_high", "sum")).reset_index()
        A["duration_s"] = (pd.to_datetime(A["last_pkt"]) - pd.to_datetime(A["first_pkt"])).dt.total_seconds()
        A["direction"] = A.apply(lambda r: "UE->arriba" if r["n_up"] > 0 else "red->UE", axis=1)
        A["confidence"] = A.apply(lambda r: "high" if r["n_high"] >= r["n_packets"] / 2 else "medium", axis=1)
        A.to_csv(out / "aggregate.csv", index=False)
        man = A.copy(); man["pcap_file"] = man["scenario_id"].map(fname)
        man["direction_mix"] = "c2s=" + man["n_c2s"].astype(int).astype(str) + ";s2c=" + man["n_s2c"].astype(int).astype(str)
        man[["pcap_file", "scenario_id", "scenario", "category", "cve", "mitre_tactic", "mitre_technique",
             "direction", "server_port", "n_packets", "n_c2s", "n_s2c", "direction_mix", "total_bytes",
             "first_pkt", "last_pkt", "duration_s", "confidence"]].to_csv(bys / "manifest.csv", index=False)
    summ = {"sha256": sig, "csv": str(a.csv), "segments": [s.name for s in segs], "frames": tot,
            "labeled": lab_n, "scenarios_csv": int(len(sc)), "scenarios_aligned": int(len(A)),
            "pcaps_by_scenario": int(len(fname)), "finished_utc": datetime.now(timezone.utc).isoformat()}
    done.write_text(json.dumps(summ, indent=2))
    pct = 100 * lab_n / tot if tot else 0
    print(f"[OK] {out}: {tot} tramas, {lab_n} etiquetadas ({pct:.1f}%), {len(A)} escenarios, "
          f"{len(fname)} pcaps por escenario", file=sys.stderr)

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
label_run.py — etiquetado DETERMINISTA y RE-EJECUTABLE de la captura N3 por cada
escenario de un CyberThreat Assessment de CyberFlood.

Salidas:
  labeled_dataset.csv     una fila por paquete N3 (índice detallado, incl. no-match).
  aggregate.csv           una fila por escenario.
  by_scenario/<id>__<cve>__<cat>__<nombre>.pcap   LA CAPTURA PARTIDA POR ESCENARIO
  by_scenario/manifest.csv   metadatos completos de cada pcap por escenario.
  by_scenario/_unmatched.pcap  paquetes sin escenario (nada se pierde).
  .done                   sha256 de las entradas (idempotencia).

Dirección c2s/s2c derivada de la UE (no de prefijos de IP). Match 5-tupla
(independiente del reloj) + respaldo 3-tupla+ventana + verificación opcional con
pcaps por-escenario de CyberFlood.
"""
import argparse, subprocess, sys, hashlib, json, re, tempfile, os
from io import StringIO
from pathlib import Path
from datetime import datetime, timedelta, timezone
import pandas as pd

TSHARK_FIELDS = ["frame.number","frame.time_epoch","ip.src","ip.dst","gtp.teid",
    "ip.src_host","ip.dst_host","tcp.srcport","tcp.dstport","udp.srcport",
    "udp.dstport","frame.len","_ws.col.protocol","ip.id","ip.flags.mf","ip.frag_offset"]

def sha256(p):
    h=hashlib.sha256()
    with open(p,"rb") as f:
        for b in iter(lambda:f.read(1<<20),b""): h.update(b)
    return h.hexdigest()

def seg_range(f):
    """(start_epoch,end_epoch) de un pcap via capinfos; None si falla."""
    try:
        out=subprocess.run(["capinfos","-a","-e","-S","-M",str(f)],
                           capture_output=True,text=True,check=True).stdout
        fl=[float(x) for x in re.findall(r":\s*([0-9]+\.?[0-9]*)",out)]
        if len(fl)>=2: return (fl[0],fl[1])
    except Exception: pass
    return None

def build_working(pcap_arg, t0, t1, out):
    """Devuelve (ruta_pcap_de_trabajo, lista_segmentos_usados)."""
    p=Path(pcap_arg)
    if p.is_file(): return p, [p]
    segs=sorted(p.glob("n3_*.pcap"))
    sel=[]
    for s in segs:
        r=seg_range(s)
        if r is None or (r[1]>=t0.timestamp() and r[0]<=t1.timestamp()): sel.append(s)
    if not sel: return None, []
    merged=out/"_merged.pcap"
    subprocess.run(["mergecap","-w",str(merged)]+[str(x) for x in sel],check=True)
    return merged, sel

# IP de la UE y prefijos con que el generador externo (p. ej. CyberFlood) identifica a la
# UE cuando es ella la atacante. Se leen de las variables de entorno UE_IP y UE_ALIASES
# (las exporta labeling/label_watcher.sh desde config/testbed.env).
UE_ALIASES=[a for a in os.environ.get("UE_ALIASES","192.168.200.").split(",") if a]
UE_IP_REAL=os.environ.get("UE_IP","192.168.100.2")

def extract(pcap, ue_ip):
    cmd=["tshark","-r",str(pcap),"-Y","gtp","-T","fields"]
    for f in TSHARK_FIELDS: cmd+=["-e",f]
    cmd+=["-E","separator=|","-E","quote=d","-E","header=y"]
    out=subprocess.run(cmd,capture_output=True,text=True,check=True).stdout
    if not out.strip(): return pd.DataFrame()
    df=pd.read_csv(StringIO(out),sep="|",quotechar='"',dtype=str)
    if df.empty: return df
    for c in ("ip.src_host","ip.dst_host"):
        df[c]=df[c].astype(str).str.split(",").str[-1]
    # GTP-U va sobre UDP 2152: en tramas con UDP interior tshark da "2152,<puerto>";
    # nos quedamos con el ultimo valor (el del paquete interior).
    last=lambda c: df[c].astype("string").str.split(",").str[-1]
    df["sp"]=last("tcp.srcport").fillna(last("udp.srcport"))
    df["dp"]=last("tcp.dstport").fillna(last("udp.dstport"))
    isrc,idst=df["ip.src_host"],df["ip.dst_host"]
    df["is_s2c"]=(isrc==ue_ip); df["is_c2s"]=(idst==ue_ip)
    c=df["is_c2s"]
    df["client_ip"]=df["ip.src_host"].where(c,df["ip.dst_host"])
    df["server_ip"]=df["ip.dst_host"].where(c,df["ip.src_host"])
    df["client_port"]=df["sp"].where(c,df["dp"])
    df["server_port"]=df["dp"].where(c,df["sp"])
    # orientacion B: la UE es el CLIENTE (ataques UE->arriba, perfil SAURON_UE_uplink_v800)
    up=(isrc==ue_ip)
    df["b_client_ip"]=df["ip.src_host"].where(up,df["ip.dst_host"])
    df["b_server_ip"]=df["ip.dst_host"].where(up,df["ip.src_host"])
    df["b_client_port"]=df["sp"].where(up,df["dp"])
    df["b_server_port"]=df["dp"].where(up,df["sp"])
    # IP interior: fragmentos (el UPF parte paquetes > MTU; solo el que reensambla lleva puertos)
    lastv=lambda c: df[c].astype("string").str.split(",").str[-1] if c in df else pd.Series(pd.NA,index=df.index)
    df["ip_id"]=lastv("ip.id")
    df["is_frag"]=(lastv("ip.flags.mf").str.lower().isin(["true","1"])) | (pd.to_numeric(lastv("ip.frag_offset"),errors="coerce").fillna(0)>0)
    df["isrc"]=isrc; df["idst"]=idst
    df["timestamp"]=pd.to_datetime(pd.to_numeric(df["frame.time_epoch"],errors="coerce"),unit="s",utc=True)
    df["frame_number"]=pd.to_numeric(df["frame.number"],errors="coerce").astype("Int64")
    for p in ("client_port","server_port","b_client_port","b_server_port"):
        df[p]=pd.to_numeric(df[p],errors="coerce").astype("Int64")
    df=df.rename(columns={"frame.len":"frame_len","_ws.col.protocol":"protocol"})
    df["frame_len"]=pd.to_numeric(df["frame_len"],errors="coerce")
    return df[["frame_number","timestamp","is_c2s","is_s2c","client_ip","client_port",
               "server_ip","server_port","frame_len","protocol",
               "b_client_ip","b_client_port","b_server_ip","b_server_port",
               "ip_id","is_frag","isrc","idst"]]

def load_scenarios(csv, mitre):
    df=pd.read_csv(csv)
    def pts(s):
        s=str(s).split("(")[0].strip(); base,_,tz=s.rpartition(" ")
        off=int(tz.replace("GMT","")) if tz.startswith("GMT") else 0
        return pd.Timestamp(datetime.strptime(base,"%Y-%m-%d %H:%M")-timedelta(hours=off),tz="UTC")
    ren={"Scenario Name":"scenario","Scenario ID":"scenario_id","Scenario Category":"category",
         "CVE ID":"cve","Checksum SHA256":"sha256","Client IP":"client_ip","Client Ports":"client_port",
         "Server IP":"server_ip","Server Ports":"server_port","Client to Server Status":"status",
         "Client to Server Start Time":"start_time"}
    df=df.rename(columns={k:v for k,v in ren.items() if k in df.columns})
    df["ts_utc"]=df["start_time"].apply(pts)
    for p in ("client_port","server_port"):
        df[p]=pd.to_numeric(df[p],errors="coerce").astype("Int64")
    for c in list(df.columns):
        lc=c.lower()
        if "tactic" in lc and "mitre_tactic" not in df: df["mitre_tactic"]=df[c]
        if "technique" in lc and "mitre_technique" not in df: df["mitre_technique"]=df[c]
    if "mitre_tactic" not in df: df["mitre_tactic"]=pd.NA
    if "mitre_technique" not in df: df["mitre_technique"]=pd.NA
    if mitre and Path(mitre).exists():
        m=pd.read_csv(mitre); key="scenario_id" if "scenario_id" in m.columns else "scenario"
        df=df.merge(m,on=key,how="left",suffixes=("","_lk"))
        for col in ("mitre_tactic","mitre_technique"):
            if col+"_lk" in df: df[col]=df[col].fillna(df[col+"_lk"])
    return df

def _nearest_in_window(left, right, lkeys, rkeys, L, window):
    """Para cada fila de left, el escenario de right con las mismas claves cuyo
    ts_utc está más cerca de timestamp (|dt|<=window). merge_asof => memoria O(n)."""
    if len(left) == 0 or len(right) == 0:
        return left.iloc[0:0].assign(**{c: pd.Series(dtype=object) for c in L})
    l = left.copy(); r = right[L + rkeys].copy()
    for a, b in zip(lkeys, rkeys):
        l["_k_" + a] = l[a].astype(str); r["_k_" + a] = r[b].astype(str)
    kk = ["_k_" + a for a in lkeys]
    l = l.dropna(subset=["timestamp"]).sort_values("timestamp")
    r = r.dropna(subset=["ts_utc"]).sort_values("ts_utc").drop(columns=rkeys)
    m = pd.merge_asof(l, r, left_on="timestamp", right_on="ts_utc", by=kk,
                      tolerance=pd.Timedelta(seconds=window), direction="nearest",
                      suffixes=("_fr", ""))
    m = m[m["scenario"].notna()]
    return m.drop(columns=kk)

def _assign(p, m, L, method):
    """Copia columnas L de m (con columna 'index' = fila de p) a p, vectorizado."""
    if len(m) == 0: return
    ix = m["index"].to_numpy()
    for col in L:
        p.loc[ix, col] = m[col].to_numpy()
    p.loc[ix, "match_method"] = method

def align(fr, sc, window):
    L=["scenario","scenario_id","category","cve","sha256","ts_utc","status","mitre_tactic","mitre_technique"]
    p=fr.merge(sc[L+["client_ip","client_port","server_ip","server_port"]],
               on=["client_ip","client_port","server_ip","server_port"],how="left")
    p["match_method"]=pd.NA
    p.loc[p["scenario"].notna(),"match_method"]="5tuple"
    um=p[p["scenario"].isna()].copy()
    if len(um):
        um=um.drop(columns=L).reset_index()
        K=["client_ip","server_ip","server_port"]
        fb=_nearest_in_window(um, sc, K, K, L, window)
        _assign(p, fb, L, "3tuple+time")
    # --- orientacion B (UE atacante): alias de la UE en el CSV (UE_ALIASES) -> UE real
    sb=sc.copy(); sb["client_ip"]=sb["client_ip"].astype(str)
    sb=sb[sb["client_ip"].apply(lambda x: any(x.startswith(a) for a in UE_ALIASES))].copy()
    if len(sb) and "b_client_ip" in p:
        sb["client_ip"]=UE_IP_REAL
        um=p[p["scenario"].isna()].copy()
        if len(um):
            BK=["b_client_ip","b_client_port","b_server_ip","b_server_port"]
            um=um.drop(columns=L).reset_index()
            sb5=sb.drop_duplicates(["client_ip","client_port","server_ip","server_port"])
            m5=um.merge(sb5[L+["client_ip","client_port","server_ip","server_port"]],
                        left_on=BK,right_on=["client_ip","client_port","server_ip","server_port"],
                        how="inner",suffixes=("_fr","")).drop_duplicates("index")
            _assign(p, m5, L, "5tuple_up")
            done=set(m5["index"].tolist())
            rest=um[~um["index"].isin(done)]
            if len(rest):
                fb=_nearest_in_window(rest, sb, ["b_client_ip","b_server_ip","b_server_port"],
                                      ["client_ip","server_ip","server_port"], L, window)
                _assign(p, fb, L, "3tuple+time_up")
            upm=p["match_method"].isin(["5tuple_up","3tuple+time_up"])
            if upm.any():
                # en B el cliente es la UE: c2s = paquetes que SALEN de la UE (subida)
                c2s=p.loc[upm,"is_s2c"].copy(); s2c=p.loc[upm,"is_c2s"].copy()
                p.loc[upm,"is_c2s"]=c2s; p.loc[upm,"is_s2c"]=s2c
                for a,b in (("client_ip","b_client_ip"),("client_port","b_client_port"),
                            ("server_ip","b_server_ip"),("server_port","b_server_port")):
                    p.loc[upm,a]=p.loc[upm,b]
    p=p.drop(columns=[c for c in p.columns if c.startswith("b_")])
    p["confidence"]=p["match_method"].map({"5tuple":"high","3tuple+time":"medium",
        "5tuple_up":"high","3tuple+time_up":"medium"}).fillna("none")
    return p

def verify_scenpcaps(p, scendir):
    d=Path(scendir); files=list(d.glob("*.pcap"))+list(d.glob("*.pcapng"))
    v=0
    for f in files:
        try:
            out=subprocess.run(["tshark","-r",str(f),"-T","fields","-e","ip.dst","-e","tcp.dstport","-e","udp.dstport"],
                               capture_output=True,text=True,check=True).stdout
        except Exception: continue
        serv=set()
        for ln in out.splitlines():
            c=ln.split("\t");
            if len(c)>=3: serv.add((c[0],c[1] or c[2]))
        stem=f.stem.lower()
        m=p["scenario"].notna() & p["scenario"].astype(str).str.lower().str.replace(" ","_").apply(
            lambda s: s[:18] in stem or stem[:18] in s)
        for i in p[m].index:
            if (str(p.at[i,"server_ip"]),str(p.at[i,"server_port"])) in serv:
                p.at[i,"confidence"]="verified"; v+=1
    print(f"[*] verificados por pcap-escenario: {v}",file=sys.stderr)
    return p

def aggregate(lab):
    g=lab.dropna(subset=["scenario_id"]).groupby("scenario_id",as_index=False)
    a=g.agg(scenario=("scenario","first"),category=("category","first"),cve=("cve","first"),
            mitre_tactic=("mitre_tactic","first"),mitre_technique=("mitre_technique","first"),
            server_port=("server_port","first"),n_packets=("frame_len","count"),
            n_c2s=("is_c2s",lambda s:int(s.sum())),n_s2c=("is_s2c",lambda s:int(s.sum())),
            total_bytes=("frame_len","sum"),first_pkt=("timestamp","min"),last_pkt=("timestamp","max"),
            confidence=("confidence",lambda s:s.mode().iat[0] if len(s.mode()) else "none"))
    a["duration_s"]=(a["last_pkt"]-a["first_pkt"]).dt.total_seconds()
    return a.sort_values("scenario_id")

def san(s):
    return re.sub(r"[^A-Za-z0-9._-]+","_",str(s))[:60].strip("_") or "NA"

def split_by_scenario(lab, working, outdir):
    """Parte la captura de trabajo en un pcap por escenario (editcap -r) con
    metadatos completos en el nombre + manifest. Determinista."""
    bs=outdir/"by_scenario"; bs.mkdir(parents=True,exist_ok=True)
    # limpiar salidas previas de este paso (idempotencia)
    for old in bs.glob("*.pcap"): old.unlink()
    rows=[]
    lab2=lab.dropna(subset=["scenario_id"]).copy()
    for sid,grp in sorted(lab2.groupby("scenario_id"),key=lambda kv:str(kv[0])):
        frames=[int(x) for x in grp["frame_number"].dropna().tolist()]
        if not frames: continue
        r0=grp.iloc[0]
        tac=r0.get("mitre_tactic")
        pre=(san(tac)+"__") if (pd.notna(tac) and str(tac).strip() not in ("","nan")) else ""
        fname=f"{pre}{san(sid)}__{san(r0['cve'])}__{san(r0['category'])}__{san(r0['scenario'])}.pcap"
        outp=bs/fname
        # editcap -r <in> <out> f1 f2 ... (trocea si la lista es enorme)
        ok=True
        for k in range(0,len(frames),2000):
            chunk=frames[k:k+2000]
            tmp=outp if k==0 else bs/(fname+f".part{k}")
            try:
                subprocess.run(["editcap","-r",str(working),str(tmp)]+[str(x) for x in chunk],check=True)
            except Exception as e:
                print(f"[!] editcap fallo en {sid}: {e}",file=sys.stderr); ok=False; break
        # si hubo partes, mergecap-las
        parts=sorted(bs.glob(fname+".part*"))
        if parts:
            subprocess.run(["mergecap","-w",str(outp),str(outp)]+[str(x) for x in parts],check=True)
            for pp in parts: pp.unlink()
        if ok:
            rows.append(dict(scenario_id=sid,scenario=r0["scenario"],category=r0["category"],
                cve=r0["cve"],mitre_tactic=r0["mitre_tactic"],mitre_technique=r0["mitre_technique"],
                direction_mix=f"c2s={int(grp['is_c2s'].sum())};s2c={int(grp['is_s2c'].sum())}",
                n_packets=len(frames),total_bytes=int(grp["frame_len"].sum()),
                confidence=(grp["confidence"].mode().iat[0] if len(grp["confidence"].mode()) else "none"),
                pcap_file=f"by_scenario/{fname}"))
    # paquetes sin escenario -> _unmatched.pcap (nada se pierde)
    un=[int(x) for x in lab[lab["scenario_id"].isna()]["frame_number"].dropna().tolist()]
    if un:
        up=bs/"_unmatched.pcap"
        if up.exists(): up.unlink()
        for k in range(0,len(un),2000):
            chunk=un[k:k+2000]; tmp=up if k==0 else bs/f"_unmatched.part{k}"
            subprocess.run(["editcap","-r",str(working),str(tmp)]+[str(x) for x in chunk],check=True)
        parts=sorted(bs.glob("_unmatched.part*"))
        if parts:
            subprocess.run(["mergecap","-w",str(up),str(up)]+[str(x) for x in parts],check=True)
            for pp in parts: pp.unlink()
    man=pd.DataFrame(rows).sort_values("scenario_id") if rows else pd.DataFrame()
    man.to_csv(bs/"manifest.csv",index=False)
    print(f"[*] pcaps por escenario: {len(rows)} | sin match: {len(un)}",file=sys.stderr)
    return len(rows)

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--csv",required=True); ap.add_argument("--pcap",required=True)
    ap.add_argument("--out",required=True); ap.add_argument("--scenpcaps",default=None)
    ap.add_argument("--mitre",default=None); ap.add_argument("--ue-ip",default=UE_IP_REAL)
    ap.add_argument("--tactic",default=None,help="táctica MITRE declarada para TODO el run")
    ap.add_argument("--technique",default=None,help="técnica MITRE declarada para TODO el run")
    ap.add_argument("--window-sec",type=int,default=120); ap.add_argument("--force",action="store_true")
    a=ap.parse_args()
    out=Path(a.out); out.mkdir(parents=True,exist_ok=True)
    pp=Path(a.pcap)
    pcaps=sorted(pp.glob("n3_*.pcap")) if pp.is_dir() else [pp]
    if not pcaps: sys.exit("no hay pcaps en "+a.pcap)
    inputs={"csv":sha256(a.csv),"pcaps":{p.name:sha256(p) for p in pcaps}}
    donef=out/".done"
    if donef.exists() and not a.force and json.loads(donef.read_text()).get("inputs")==inputs:
        print("[=] sin cambios; no recomputo (usa --force).",file=sys.stderr); return
    sc=load_scenarios(a.csv,a.mitre)
    # táctica/técnica declarada por el usuario para TODO el run (autoritativa)
    if a.tactic: sc["mitre_tactic"]=a.tactic
    if a.technique: sc["mitre_technique"]=a.technique
    t0,t1=sc["ts_utc"].min()-timedelta(seconds=a.window_sec), sc["ts_utc"].max()+timedelta(hours=3)
    working,used=build_working(a.pcap,t0,t1,out)
    if working is None: sys.exit("no hay segmentos de captura en la ventana del run")
    fr=extract(working,a.ue_ip)
    print(f"[*] tramas N3={len(fr)} (segmentos usados={len(used)}) | escenarios CSV={len(sc)}",file=sys.stderr)
    lab=align(fr,sc,a.window_sec)
    if a.scenpcaps: lab=verify_scenpcaps(lab,a.scenpcaps)
    lab=lab.sort_values("frame_number").reset_index(drop=True)
    agg=aggregate(lab)
    lab.to_csv(out/"labeled_dataset.csv",index=False)
    agg.to_csv(out/"aggregate.csv",index=False)
    nsplit=split_by_scenario(lab,working,out)
    m=int(lab["scenario"].notna().sum())
    donef.write_text(json.dumps({"inputs":inputs,"labeled_at":datetime.now(timezone.utc).isoformat(),
        "frames":len(lab),"labeled":m,"scenarios_aligned":int(agg["scenario_id"].nunique()),
        "pcaps_by_scenario":nsplit,"c2s":int(lab["is_c2s"].sum()),"s2c":int(lab["is_s2c"].sum())},indent=2))
    print(f"[OK] {out}: {len(lab)} tramas, {m} etiquetadas ({100*m/max(1,len(lab)):.1f}%), "
          f"{agg['scenario_id'].nunique()} escenarios, {nsplit} pcaps por escenario | "
          f"c2s={int(lab['is_c2s'].sum())} s2c={int(lab['is_s2c'].sum())}",file=sys.stderr)

if __name__=="__main__": main()

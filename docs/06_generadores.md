# 6. Generadores de tráfico

> ⚠️ Solo en un laboratorio aislado y con equipos propios. Un flood mal
> dirigido puede dejar sin servicio una red real, y lanzarlo contra terceros
> es ilegal.

Los tres scripts de [`generators/`](../generators/) producen tráfico contra la
UE (`TARGET_IP`) a través del plano de usuario 5G y **capturan cada run por
separado** dentro del contenedor `upf`: en N3 (`UPF_N3_IF`, encapsulado) y en
la interfaz de datos (`UPF_PDU_IF`, sin encapsular). Son independientes de la
captura continua (pueden convivir con ella).

Cada run deja en `$SAURON_ROOT/raw/<run_id>/`:

- `N3.pcap` y `pdu.pcap`: las dos capturas;
- `manifest.json`: parámetros, horas de inicio y fin, recuentos y sha256.

Se recomienda lanzarlos dentro de `screen` porque duran minutos u horas:

```bash
screen -S grid -dm bash generators/run_grid.sh
```

## 6.1. `run_sweep.sh` — barrido de saturación

Envía SYN al puerto 443 a 200, 1.000, 2.000, 5.000 y 10.000 paquetes por
segundo (30 s cada tasa) y una celda final en modo `--flood` (10 s).
Compara cuántos paquetes se enviaron con cuántos atravesaron N3 y llegaron al
UPF: sirve para saber **hasta qué tasa el testbed transporta todo** sin
perder paquetes. Resultado en `sweep_results.csv`.

## 6.2. `run_grid.sh` — rejilla de floods

Recorre una lista de celdas `tipo × puerto × tasa × repeticiones` (SYN a 443,
80 y 22; UDP a 53; ACK a 443; ICMP; y SYN sin falsificar el origen), 180 s
por run. Para cada run cuenta las tramas de N3 que corresponden al ataque con
un filtro de tshark propio de la celda. Genera además un índice
`<fecha>_grid_index.csv` con todos los runs.

Para cambiar la rejilla, edita el array `CELLS`; cada línea es:

```
etiqueta|TIPO|opciones de hping3|puerto|tasa|repeticiones|filtro tshark de las tramas del ataque
```

## 6.3. `run_nominal.sh` — tráfico normal

Simula `WORKERS` usuarios (5 por defecto) que piden páginas HTTP/HTTPS a la UE
con `curl`. Entre petición y petición cada usuario espera un tiempo aleatorio
de **cola pesada** (distribución de Pareto, media 1,5 s, máximo 20 s), que se
parece más a una persona navegando que un intervalo fijo.

Variables (se pueden pasar al lanzarlo):

```bash
N_RUNS=5 DUR=180 WORKERS=5 bash generators/run_nominal.sh
```

Sirve como **clase normal** (benigna) para entrenar o evaluar detectores. Ten
en cuenta que es tráfico muy homogéneo (un tipo de cliente, un servidor web):
para evaluaciones exigentes conviene añadir tráfico normal más variado.

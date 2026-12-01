# 5. Etiquetado automático

## 5.1. Qué se quiere obtener

Para cada paquete capturado en N3: **¿qué ataque (escenario) lo generó?**
Y, para cada escenario, un PCAP propio con solo sus paquetes. Así un
investigador puede, por ejemplo, abrir en Wireshark un ataque concreto o
entrenar un modelo con todos los ataques de una categoría.

El etiquetado es:

- **determinista**: los mismos ficheros de entrada dan siempre el mismo resultado;
- **offline**: puede hacerse días o semanas después del run;
- **idempotente**: si no ha cambiado nada, no se recalcula.

## 5.2. Cómo se lanza

1. Termina el run en el generador (p. ej. CyberFlood) y descarga su informe CSV.
2. Crea una carpeta para el run y deja el CSV dentro:

```
$SAURON_ROOT/incoming/2026-11-17_uplink_discovery/
├── report.csv        (obligatorio) informe del generador
├── tactic.txt        (opcional) línea 1: táctica MITRE; línea 2: técnica
├── mitre.csv         (opcional) columnas scenario_id, mitre_tactic, mitre_technique
└── scenpcaps/        (opcional) PCAPs por escenario exportados del generador
```

3. En el siguiente ciclo del supervisor (≤ 60 s), `label_watcher.sh` lo
   detecta y lanza el etiquetador. El resultado aparece en
   `$SAURON_ROOT/labeled/2026-11-17_uplink_discovery/`.

También puede lanzarse a mano:

```bash
python3 labeling/label_big.py --csv incoming/<run>/report.csv \
        --pcap $SAURON_ROOT/raw/cta_capture --out labeled/<run> [--tactic "Discovery"]
```

**¿Por qué `tactic.txt`?** El informe de CyberFlood incluye nombre, categoría
y CVE de cada escenario, pero no su táctica MITRE. Como cada run se lanza con
una táctica elegida por quien lo ejecuta, basta con declararla una vez por run
y el etiquetador la añade a todos los escenarios (columnas y nombre del PCAP).

## 5.3. El algoritmo paso a paso

### Paso 1 — Seleccionar la captura del run

Del informe se toman la hora del primer y del último escenario. Con
`capinfos` se mira la hora de inicio y fin de cada segmento `n3_*.pcap` y se
eligen los que solapan con esa ventana (con un margen antes y después).

> Las horas del informe de CyberFlood vienen en hora local con zona
> (`2026-11-17 14:25 GMT+1`); se convierten a UTC antes de comparar.

### Paso 2 — Extraer los campos de cada trama

Con `tshark` se extraen, de cada paquete GTP-U: número de trama, hora, IPs y
puertos **interiores**, longitud, protocolo e información de fragmentación.

Detalle práctico: en N3 cada trama tiene dos cabeceras IP (exterior e
interior) y tshark devuelve los dos valores separados por coma
(`172.22.0.8,192.168.100.2`). El script se queda siempre con el **último**,
que es el del paquete interior. Lo mismo con los puertos UDP: en una trama con
UDP interior, tshark da `2152,53`, y nos quedamos con `53`.

### Paso 3 — Orientar cada paquete (cliente/servidor)

La dirección se decide con la IP de la UE (`UE_IP`), no con prefijos de red:

- si el paquete va **hacia** la UE → `is_c2s` (de cliente a servidor, en un
  ataque contra la UE);
- si **sale** de la UE → `is_s2c`.

Con eso se construye la 5-tupla orientada (IP y puerto del cliente, IP y
puerto del servidor), igual que la que aparece en el informe.

### Paso 4 — Emparejar con el informe

Se aplican varias reglas en orden; cada paquete se queda con la primera que
encaja, y se anota cuál fue (`match_method`) y con qué confianza:

| Orden | Regla | `match_method` | Confianza |
|---|---|---|---|
| 1 | 5-tupla exacta (cliente IP:puerto, servidor IP:puerto). CyberFlood usa un puerto de cliente distinto por escenario, así que es una huella casi única e independiente del reloj. | `5tuple` | high |
| 2 | Si no: 3-tupla (cliente IP, servidor IP, servidor puerto) y el escenario cuya hora de inicio esté **más cerca**, dentro de `--window-sec` (120 s). Recoge retransmisiones con otro puerto. | `3tuple+time` | medium |
| 3 | Igual que 1, pero con la UE como **cliente** (ataques desde la UE). La IP con que el generador nombra a la UE (`UE_ALIASES`, p. ej. `192.168.200.2`) se traduce a `UE_IP`. | `5tuple_up` | high |
| 4 | Igual que 2 con la UE como cliente. | `3tuple+time_up` | medium |
| 5 | Fragmentos IP sin puertos (solo `label_big.py`): heredan la etiqueta de la trama que completa el paquete, con la misma (IP origen, IP destino, identificador IP), buscando hacia delante como mucho 64 tramas. | `fragment` | (la heredada) |

La regla 2 usa `pandas.merge_asof`, que busca el vecino más cercano en el
tiempo sin generar todas las combinaciones posibles (una versión anterior que
lo hacía se quedaba sin memoria en runs grandes).

La regla 5 es importante en la subida: el UPF parte los paquetes que superan
la MTU del túnel, y solo el último fragmento lleva los puertos. Sin esta regla,
en un run de subida solo se etiquetaba el 59,5 % de las tramas (y ~13 % de los
bytes); con ella, ~96 %.

Si se aporta `scenpcaps/`, `label_run.py` además marca como `verified` los
paquetes cuyo servidor coincide con el PCAP que el propio generador guardó
para ese escenario.

### Paso 5 — Escribir los resultados

```
labeled/<run>/
├── labeled_dataset.csv(.gz)   una fila por trama N3 (incluidas las no emparejadas)
├── aggregate.csv              una fila por escenario
├── by_scenario/
│   ├── <Tactica>__<id>__<cve>__<categoria>__<nombre>.pcap(.gz)
│   ├── manifest.csv           metadatos de cada PCAP por escenario
│   └── _unmatched.pcap(.gz)   tramas sin escenario (no se pierde nada)
└── .done                      resumen y huella de las entradas (idempotencia)
```

Columnas principales de `labeled_dataset`:

| Columna | Significado |
|---|---|
| `segment` | Segmento de captura del que viene (solo `label_big.py`). |
| `frame_number`, `timestamp` | Posición y hora de la trama dentro del segmento/captura. |
| `is_c2s`, `is_s2c` | Dirección respecto al cliente del escenario. |
| `client_ip`, `client_port`, `server_ip`, `server_port` | 5-tupla orientada. |
| `frame_len`, `protocol` | Longitud de la trama y protocolo según tshark. |
| `ip_id`, `is_frag` | Identificador IP interior y si es un fragmento. |
| `scenario`, `scenario_id`, `category`, `cve` | Del informe del generador. |
| `mitre_tactic`, `mitre_technique` | De `tactic.txt` o `mitre.csv`. |
| `match_method`, `confidence` | Regla que asignó la etiqueta y su confianza (`none` = sin escenario). |

Ejemplo de uso con pandas:

```python
import pandas as pd
d = pd.read_csv("labeled/<run>/labeled_dataset.csv.gz")
print(d.confidence.value_counts())                 # cuánto se ha etiquetado
print(d.groupby("category").frame_len.sum())       # bytes por categoría de ataque
```

## 5.4. `label_run.py` frente a `label_big.py`

| | `label_run.py` | `label_big.py` |
|---|---|---|
| Para | Runs de hasta unos cientos de MB | Runs de GB (horas de captura) |
| Cómo | Une los segmentos con `mergecap` y procesa todo de una vez | Procesa segmento a segmento (memoria acotada) |
| PCAP por escenario | `editcap -r` sobre la captura unida | Lector PCAP propio en streaming, salida `.pcap.gz` |
| Fragmentos | No | Sí (regla 5) |
| Salida | `.csv`, `.pcap` | `.csv.gz`, `.pcap.gz` (Wireshark y tshark los leen directamente) |

`label_big.py` reutiliza las funciones de `label_run.py` (`extract`,
`load_scenarios`, `align`), así que la lógica de emparejamiento es la misma.
El watcher usa `label_big.py` para todos los runs nuevos.

## 5.5. Idempotencia

`.done` guarda una huella (sha256) de las entradas: el CSV, la táctica y los
segmentos usados. Si se vuelve a lanzar y la huella coincide, el etiquetador
termina sin hacer nada («sin cambios»). Para forzar el recálculo: `--force`,
o modificar `tactic.txt`/el CSV.

## 5.6. Resultados de validación

| Run | Tramas en N3 | Etiquetadas | Escenarios |
|---|---|---|---|
| Ataques hacia la UE, 90 min | 2.070 | 2.055 (99,3 %) | 254 |
| Ataques desde la UE, 12 h 49 min | 9,8 M | ~96 % | 15.544 lanzados |

## 5.7. Limitaciones

- Solo se etiqueta lo que deja tráfico en N3. En nuestras pruebas, cerca de la
  mitad de los escenarios de CyberFlood hacia la UE no dejaban tráfico: o
  apuntaban a una segunda IP de servidor que no existía, o a puertos que el
  servidor víctima no ofrece. Revisa `aggregate.csv` frente al informe.
- Si dos escenarios comparten 3-tupla y empiezan casi a la vez, la regla 2
  puede asignar paquetes al vecino equivocado; por eso su confianza es `medium`.
- El reloj del host y el del generador deben estar razonablemente sincronizados
  (NTP) para las reglas basadas en tiempo; la 5-tupla no depende del reloj.

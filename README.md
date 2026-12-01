# sauron-testbed

Herramientas para **capturar y etiquetar automáticamente tráfico de ataques en
el plano de usuario de una red 5G de laboratorio** (Open5GS + UERANSIM en
docker). Es la infraestructura de datos del proyecto SAURON: generar trazas
reales y etiquetadas para entrenar y evaluar generadores de tráfico sintético
y detectores de amenazas.

> ⚠️ **Solo para laboratorios aislados.** Los generadores de este repositorio
> lanzan floods (hping3) y el sistema está pensado para tráfico de ataque
> producido por herramientas como CyberFlood. No los uses nunca contra redes o
> equipos que no sean tuyos y estén aislados.

## ¿Qué problema resuelve?

Para entrenar un detector de ataques hacen falta muchos ejemplos de tráfico
**etiquetado**: para cada paquete, saber qué ataque lo generó. En una red 5G
eso tiene tres dificultades, y este repositorio resuelve cada una:

| Dificultad | Solución en el repositorio |
|---|---|
| El tráfico de la UE viaja **encapsulado** (GTP-U) por la interfaz N3, y ahí es donde un operador lo vería. | Captura continua en N3 desde el host ([`capture/`](capture/)). |
| Con la configuración por defecto, las **respuestas** de la víctima no vuelven por el túnel 5G: solo se captura media conversación. | Arreglo del camino de respuesta y rutas de subida ([`net/`](net/)). |
| Un run de un generador de ataques produce miles de escenarios mezclados; hay que saber **qué paquete pertenece a qué ataque**. | Etiquetado determinista paquete a paquete y un PCAP por escenario ([`labeling/`](labeling/)). |

Además, todo funciona de forma **autónoma**: un supervisor mantiene la
captura y los arreglos de red, y etiqueta cada run en cuanto llegan sus
ficheros, aunque nadie esté conectado.

## Arquitectura en una imagen

```
                       generador de tráfico (CyberFlood, hping3, curl...)
                                         │
                                         ▼
   ┌───────────────────────────── host Linux ──────────────────────────────┐
   │                                                                       │
   │   UPF (Open5GS) ◄──── N3: GTP-U, UDP 2152 ────► gNB ◄──► UE (nr_ue)    │
   │                          │  bridge docker                  │ DNAT     │
   │                          │                                 ▼          │
   │            capture_daemon.sh (tcpdump -s0)          servidor víctima  │
   │                          │                                            │
   │                          ▼                                            │
   │        raw/cta_capture/n3_AAAAMMDD-HHMMSS.pcap   (captura continua)   │
   │                          │                                            │
   │  incoming/<run>/report.csv ──► label_watcher.sh ──► label_big.py      │
   │                                                       │               │
   │                    labeled/<run>/ ◄───────────────────┘               │
   │                      ├─ labeled_dataset.csv.gz  (una fila por paquete)│
   │                      ├─ aggregate.csv           (una fila por ataque) │
   │                      └─ by_scenario/*.pcap.gz   (un PCAP por ataque)  │
   │                                                                       │
   │  sauron_supervisor.sh (screen): cada 60 s mantiene todo lo anterior   │
   └───────────────────────────────────────────────────────────────────────┘
```

## Estructura del repositorio

```
sauron-testbed/
├── config/testbed.env.example   IPs, interfaces y rutas del testbed (copiar a testbed.env)
├── lib/common.sh                carga la configuración y funciones comunes
├── net/                         arreglos de red (todos idempotentes, con su rollback)
│   ├── docker_user_accept.sh    acepta la red de las UEs en la cadena DOCKER-USER
│   ├── fix_reply_path.sh        las respuestas vuelven por el túnel 5G
│   ├── uplink_path.sh           la UE puede actuar como atacante (subida)
│   ├── rollback_*.sh            deshacen los anteriores
│   └── status.sh                comprobación rápida del testbed (solo lectura)
├── capture/
│   ├── capture_daemon.sh        captura continua de N3 en segmentos de 10 min
│   ├── sauron_supervisor.sh     bucle autónomo: red + captura + etiquetado + disco
│   └── install_supervisor.sh    arranca el supervisor en screen
├── labeling/
│   ├── label_watcher.sh         detecta runs nuevos en incoming/ y los etiqueta
│   ├── label_run.py             etiquetador (runs pequeños/medianos)
│   ├── label_big.py             etiquetador por segmentos (runs de GB)
│   └── requirements.txt
├── generators/                  experimentos reproducibles con captura propia
│   ├── run_sweep.sh             barrido de saturación (SYN a tasas crecientes)
│   ├── run_grid.sh              rejilla de floods (tipo × tasa × repeticiones)
│   └── run_nominal.sh           tráfico normal (usuarios navegando)
└── docs/                        documentación detallada (empieza por docs/README.md)
```

## Inicio rápido

Requisitos: un host Linux (probado en Ubuntu) con el núcleo 5G desplegado en
docker, `tcpdump`, `tshark`/`editcap`/`mergecap`/`capinfos` (paquete
`tshark`), `screen`, `python3` con `pandas`, y `sudo` sin contraseña para
`tcpdump`, `iptables` e `ip`. Detalles en [docs/02_instalacion.md](docs/02_instalacion.md).

```bash
git clone https://github.com/<usuario>/sauron-testbed.git
cd sauron-testbed
cp config/testbed.env.example config/testbed.env
nano config/testbed.env                 # adapta IPs, contenedores y rutas

bash net/status.sh                      # ¿está todo en su sitio?
bash net/docker_user_accept.sh          # acepta la red de las UEs en docker
bash net/fix_reply_path.sh              # respuestas por el túnel 5G
bash capture/install_supervisor.sh      # captura + etiquetado autónomos
```

Para etiquetar un run: crea `~/sauron_corpus/incoming/<nombre_del_run>/` y
deja dentro el informe CSV del generador (`report.csv`). En menos de un minuto
aparecerá el resultado en `~/sauron_corpus/labeled/<nombre_del_run>/`. Ver
[docs/05_etiquetado.md](docs/05_etiquetado.md).

## Documentación

| Documento | Contenido |
|---|---|
| [docs/README.md](docs/README.md) | Índice y orden de lectura recomendado |
| [docs/01_conceptos.md](docs/01_conceptos.md) | 5G, N3, GTP-U, UE, UPF, PCAP... explicado desde cero |
| [docs/02_instalacion.md](docs/02_instalacion.md) | Requisitos, configuración y permisos |
| [docs/03_forwarding.md](docs/03_forwarding.md) | Por qué se pierden las respuestas y cómo se arregla |
| [docs/04_captura.md](docs/04_captura.md) | Captura continua y supervisor autónomo |
| [docs/05_etiquetado.md](docs/05_etiquetado.md) | Algoritmo de etiquetado y formato de las salidas |
| [docs/06_generadores.md](docs/06_generadores.md) | Experimentos con hping3 y tráfico nominal |
| [docs/07_operacion.md](docs/07_operacion.md) | Operación diaria y resolución de problemas |

## Principios de diseño

1. **Las capturas crudas son sagradas.** Nada en este repositorio borra un
   PCAP crudo. Los CSV son vistas derivadas y pierden información.
2. **Captura y etiquetado separados.** La captura es continua y no sabe nada
   de ataques; el etiquetado es offline, determinista y se puede repetir.
3. **Idempotencia.** Todos los scripts pueden ejecutarse varias veces sin
   efectos secundarios; el etiquetador no recalcula si nada ha cambiado.
4. **Robustez a desconexiones.** Nada depende de una sesión SSH abierta.
5. **Configuración fuera del código.** Todo lo específico del testbed está en
   `config/testbed.env`.

## Qué NO incluye

- El despliegue del núcleo 5G (Open5GS + UERANSIM) ni la configuración del
  puente de la UE (DNAT hacia el servidor víctima, rutas del host hacia la red
  de las UEs): son requisitos previos, descritos en
  [docs/02_instalacion.md](docs/02_instalacion.md).
- Datos: ninguna captura ni dataset se publica aquí (`.gitignore` los excluye).

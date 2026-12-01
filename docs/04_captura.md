# 4. Captura continua y supervisor

## 4.1. Idea

En lugar de arrancar y parar una captura para cada experimento, se captura
**todo el tráfico N3 de forma continua**, 24 horas al día. Luego, el
etiquetador recorta de esa captura la ventana temporal de cada run.

Ventajas:

- No hay que coordinar la captura con el generador: si un run empieza de
  madrugada o dura 12 horas, ya se está capturando.
- Si alguien se desconecta (SSH, VPN), no se pierde nada.
- Los PCAP crudos se conservan siempre como verdad de referencia.

## 4.2. `capture/capture_daemon.sh`

Ejecuta `tcpdump` en el **host**, sobre el bridge docker de N3:

```bash
tcpdump -i <bridge> -n -s0 -U -Z <usuario> -G 600 \
        -w raw/cta_capture/n3_%Y%m%d-%H%M%S.pcap udp port 2152
```

| Opción | Para qué |
|---|---|
| `-i <bridge>` | El bridge se busca por la IP `N3_BRIDGE_GW`, porque su nombre (`br-xxxx`) cambia si se recrea la red docker. |
| `udp port 2152` | Solo GTP-U: el plano de usuario. |
| `-s0` | Guarda cada paquete completo (sin truncar la carga). |
| `-U` | Escribe cada paquete al instante: si el proceso muere, no se pierde lo capturado. |
| `-G 600` + `%Y%m%d-%H%M%S` | Abre un fichero nuevo cada 10 minutos. Ficheros pequeños, fáciles de mover y de seleccionar por tiempo. |
| `-Z <usuario>` | Tras abrir la interfaz como root, tcpdump pasa a ser el usuario normal: los ficheros no quedan a nombre de root. |
| `-n` | No resuelve nombres (más rápido y sin tráfico DNS extra). |

Además:

- **Instancia única con `flock`.** Si por error se lanzan dos capturas, la
  segunda no consigue el cerrojo (`capture/capture.lock`) y termina. Así nunca
  hay dos procesos escribiendo en los mismos ficheros.
- **Manifest.** Al arrancar escribe `raw/cta_capture/capture_manifest.json`
  con la interfaz, el filtro y la hora de inicio.

¿Por qué en el host y no dentro del contenedor `upf`? Porque sobrevive a
reinicios del contenedor, no hay que copiar ficheros con `docker cp` y no
depende de que el contenedor tenga espacio en `/tmp`.

## 4.3. `capture/sauron_supervisor.sh`

Un bucle infinito que, cada `SUPERVISOR_PERIOD_S` (60 s):

1. Comprueba los arreglos de red (`DOCKER-USER`, camino de respuesta y, si
   existe `config/ENABLE_UPLINK`, ruta de subida) y los reaplica si faltan.
2. Comprueba que hay un `tcpdump` capturando en el bridge; si no, lo relanza.
3. Llama a `labeling/label_watcher.sh` para etiquetar los runs nuevos.
4. Avisa en el log si queda poco disco. **Nunca borra capturas.**
5. Cada media hora escribe un latido (*heartbeat*).

Todo queda en `$SAURON_ROOT/capture/supervisor.log`:

```
2026-11-17T13:16:02Z supervisor START (pid 81234)
2026-11-17T13:16:02Z captura (re)lanzada iface=br-5a44d9f02aa9
2026-11-17T14:00:05Z heartbeat (captura y watcher vivos)
2026-11-18T09:12:44Z fix de respuesta reaplicado
```

## 4.4. Arrancarlo: `capture/install_supervisor.sh`

Lanza el supervisor dentro de una sesión `screen` llamada `sauron` y muestra
el estado. `screen` permite que el proceso siga vivo al cerrar la sesión SSH.

```bash
bash capture/install_supervisor.sh
screen -r sauron        # ver el supervisor (salir sin pararlo: Ctrl-a y luego d)
```

**Limitación conocida:** `screen` no sobrevive a un reinicio de la máquina.
Tras reiniciar, vuelve a ejecutar `install_supervisor.sh`. Si se quiere
arranque automático, la mejora natural es una unidad de `systemd` que ejecute
`capture/sauron_supervisor.sh` (queda como trabajo futuro).

## 4.5. Cuánto ocupa

Depende del tráfico. Como referencia, en nuestro testbed:

| Tipo de run | Duración | Tamaño en N3 |
|---|---|---|
| CyberFlood, ataques hacia la UE | 90 min | ~2.000 tramas (muy poco) |
| CyberFlood, ataques desde la UE | 12 h 49 min | 6,6 GB / 9,8 M tramas |
| Flood SYN a 10.000 pps | 3 min | ~1,8 M tramas |

Con el testbed en reposo, los segmentos de 10 minutos casi no ocupan.

# 2. Instalación y configuración

## 2.1. Requisitos de la máquina

- Linux (probado en Ubuntu Server) con **docker**.
- El núcleo 5G **ya desplegado** en docker: Open5GS (con un contenedor `upf`)
  y UERANSIM (gNB y una UE en el contenedor `nr_ue`) con una sesión PDU
  activa. Este repositorio no instala el núcleo 5G.
- Paquetes:

```bash
sudo apt install tcpdump tshark screen python3 python3-pandas hping3 curl
```

  `tshark` incluye `editcap`, `mergecap` y `capinfos`. `hping3` y `curl` solo
  hacen falta para los generadores.

- Espacio en disco: un run largo de CyberFlood puede ocupar varios GB de
  captura. El supervisor avisa por debajo de `DISK_MIN_KB` (5 GB), pero
  **nunca borra nada**.

## 2.2. Requisitos del testbed (fuera de este repositorio)

Para que el tráfico de un generador externo llegue a la UE y vuelva, el
testbed debe tener ya configurado:

1. **Ruta en el host hacia la red de las UEs** a través del UPF, para que el
   tráfico dirigido a `192.168.100.0/24` entre en el núcleo 5G y baje por N3.
   Ejemplo orientativo: `sudo ip route add 192.168.100.0/24 via <IP del upf en el bridge>`.
2. **Reenvío desde la UE hacia un servidor víctima** (DNAT dentro de `nr_ue`),
   porque la UE no ofrece servicios propios. Ejemplo orientativo, uno por
   puerto: `iptables -t nat -A PREROUTING -i uesimtun0 -p tcp --dport 443 -j DNAT --to-destination <IP víctima>`.
3. Si el generador está en otra máquina, una ruta en el generador hacia
   `192.168.100.0/24` con el host como siguiente salto.

Estos pasos dependen de cada despliegue y los gestiona quien administra el
testbed. Los arreglos de [03_forwarding.md](03_forwarding.md) se aplican
**encima** de esa configuración y no la modifican.

## 2.3. Permisos (sudo)

Los scripts usan `sudo` para `tcpdump`, `iptables` e `ip`, y llaman a `docker`.
Como el supervisor corre sin nadie delante, `sudo` no puede pedir contraseña.
Opción recomendada: una regla limitada a esos programas
(`sudo visudo -f /etc/sudoers.d/sauron`):

```
tu_usuario ALL=(root) NOPASSWD: /usr/bin/tcpdump, /usr/sbin/iptables, /usr/sbin/ip, /usr/sbin/hping3
```

Las rutas pueden variar según la distribución: compruébalas con
`command -v tcpdump iptables ip hping3`. Ten en cuenta que dar `ip` e
`iptables` sin contraseña equivale casi a dar permisos de administrador: es
aceptable en una máquina de laboratorio, no en un servidor compartido.

Y el usuario debe pertenecer al grupo `docker` (`sudo usermod -aG docker tu_usuario`,
cerrar sesión y volver a entrar).

## 2.4. Configuración: `config/testbed.env`

```bash
cp config/testbed.env.example config/testbed.env
```

Cómo averiguar cada valor:

| Variable | Cómo obtenerla |
|---|---|
| `UE_CONTAINER`, `UPF_CONTAINER` | `docker ps --format '{{.Names}}'` |
| `UE_IP` | `docker exec nr_ue ip -4 addr show uesimtun0` |
| `UE_TUN_IF` | Igual que la anterior (nombre de la interfaz túnel). |
| `UE_ROUTE_TABLE` | `docker exec nr_ue ip rule` (UERANSIM crea una tabla para el túnel, p. ej. `rt_uesimtun0`). |
| `UE_DOCKER_IP` | `docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' nr_ue` |
| `N3_BRIDGE_GW` | La IP del host en el bridge docker: `ip -o -4 addr show \| grep br-` |
| `UPF_N3_IF`, `UPF_PDU_IF` | `docker exec upf ip -o addr` (la del bridge y la interfaz `ogstun`). |
| `HOST_IF` | Interfaz del host por la que llega el generador: `ip route get <IP del generador>` |
| `UE_NET` | La red de las UEs (configuración del SMF/UPF). |
| `UPLINK_*`, `UE_ALIASES` | Solo si la UE actúa como atacante; ver [03_forwarding.md](03_forwarding.md). |
| `SAURON_ROOT` | Carpeta de datos con espacio suficiente. |

Comprueba el resultado:

```bash
bash net/status.sh
```

## 2.5. Puesta en marcha

```bash
bash net/docker_user_accept.sh        # tráfico hacia/desde la UE permitido por docker
bash net/fix_reply_path.sh            # respuestas por el túnel 5G
# solo si la UE va a atacar (subida):
bash net/uplink_path.sh && touch config/ENABLE_UPLINK
bash capture/install_supervisor.sh    # captura + etiquetado autónomos
```

`config/ENABLE_UPLINK` indica al supervisor que también debe mantener la ruta
de subida. Si no existe, el supervisor no la toca.

## 2.6. Desinstalar o volver al estado inicial

```bash
screen -S sauron -X quit              # parar el supervisor
sudo pkill -f "tcpdump.*2152"         # parar la captura continua
bash net/rollback_uplink_path.sh
bash net/rollback_reply_path.sh
bash net/docker_user_accept.sh --undo
```

Las capturas y los datos etiquetados se quedan en `$SAURON_ROOT`.

# 1. Conceptos básicos

## 1.1. La red 5G del laboratorio

Una red 5G tiene tres piezas que nos importan:

| Pieza | Qué es | En el laboratorio |
|---|---|---|
| **UE** (*User Equipment*) | El terminal: un móvil, un router 5G, un sensor. | Contenedor `nr_ue` (UERANSIM). Recibe la IP `192.168.100.2`. |
| **gNB** | La estación base (la «antena»). | Contenedor de UERANSIM que simula la radio. |
| **Núcleo 5G** | Autentica a la UE, le asigna IP y encamina sus datos. | Open5GS en varios contenedores (AMF, SMF, UPF...). |

Dentro del núcleo, el **UPF** (*User Plane Function*) es el router por el que
pasa todo el tráfico de datos de las UEs. Separa dos mundos:

- la **red de datos** (internet, o en el laboratorio, los servidores), y
- la **red de acceso** (gNB y UEs).

Cuando la UE se conecta, el núcleo le abre una **sesión PDU**: un «túnel»
entre la UE y el UPF por el que viaja todo su tráfico. Dentro de `nr_ue` ese
túnel aparece como la interfaz `uesimtun0`.

## 1.2. La interfaz N3 y GTP-U

Entre el gNB y el UPF, el tráfico de la UE viaja **encapsulado**: cada paquete
original de la UE se mete dentro de otro paquete. Esa conexión se llama
interfaz **N3** y el protocolo de encapsulado es **GTP-U** (puerto UDP 2152).

```
 ┌──────────── paquete en N3 ────────────────────────────────────────────┐
 │ IP exterior   │ UDP 2152 │ GTP-U (TEID) │ IP interior │ TCP/UDP │ datos │
 │ gNB <-> UPF   │          │ id. del túnel│ UE <-> servidor               │
 └───────────────┴──────────┴──────────────┴───────────────────────────────┘
```

- La **IP exterior** dice entre qué nodos de la red 5G viaja (gNB y UPF).
- El **TEID** identifica el túnel (la sesión de una UE concreta).
- El **paquete interior** es el tráfico real de la UE: es lo que nos interesa
  etiquetar.

¿Por qué capturar en N3? Porque es donde un operador de red vería el tráfico de
sus clientes, y donde se desplegaría un detector de amenazas del plano de
usuario. Los scripts extraen los campos del paquete interior con `tshark`.

## 1.3. Bajada y subida

- **Bajada (*downlink*)**: un equipo de la red de datos envía tráfico a la UE.
  En nuestros experimentos de ataque, el atacante está fuera y la **víctima es
  la UE**. Como `nr_ue` no ofrece servicios, reenvía (DNAT) ese tráfico a un
  **servidor víctima** real.
- **Subida (*uplink*)**: la UE envía tráfico hacia fuera. Si la **UE es el
  atacante**, el tráfico sale de ella hacia un servidor de la red de datos.

## 1.4. Capturas y herramientas

| Término | Significado |
|---|---|
| **PCAP** | Fichero con paquetes capturados. Se abre con Wireshark o `tshark`. |
| `tcpdump` | Programa que captura paquetes de una interfaz y los guarda en PCAP. `-s0` = guarda cada paquete completo. |
| `tshark` | Versión de línea de comandos de Wireshark: lee un PCAP y extrae campos. |
| `editcap`, `mergecap`, `capinfos` | Utilidades de Wireshark: recortar, unir e inspeccionar PCAPs. |
| **Trama** | Un paquete capturado (con su número de orden en el PCAP). |

## 1.5. Flujos y 5-tupla

Un **flujo** es una conversación entre dos programas. Se identifica por la
**5-tupla**: (IP origen, puerto origen, IP destino, puerto destino,
protocolo). En los scripts usamos la versión orientada:

- **cliente**: quien inicia la conversación (IP y puerto del cliente);
- **servidor**: quien la recibe (IP y puerto del servidor).

La 5-tupla es la «huella» que permite relacionar un paquete capturado con el
ataque que lo produjo.

## 1.6. Generadores de tráfico y escenarios

- **CyberFlood** es un equipo comercial que reproduce miles de ataques reales
  (explotación de vulnerabilidades, malware, etc.). Cada ataque concreto es un
  **escenario**, con nombre, identificador, categoría y, a veces, un **CVE**
  (identificador público de la vulnerabilidad).
- Al terminar, CyberFlood genera un **informe CSV** con una fila por
  escenario: cuándo empezó, qué IPs y puertos usó, si tuvo éxito...
- **MITRE ATT&CK** es una clasificación estándar de técnicas de ataque
  agrupadas en **tácticas** (Ejecución, Descubrimiento, Impacto...).
- **hping3** es una herramienta de línea de comandos para generar paquetes a
  medida; aquí se usa para floods (inundaciones) de SYN, UDP, ACK o ICMP.

## 1.7. Docker y la red del host

El núcleo 5G corre en contenedores docker unidos por una red virtual (un
**bridge**, por ejemplo `172.22.0.0/24`). El host ve ese bridge como una
interfaz más (`br-xxxxxxxx`) con la IP `172.22.0.1`, y por eso puede capturar
el tráfico N3 sin entrar en ningún contenedor.

Docker añade sus propias reglas de cortafuegos (`iptables`). La cadena
**DOCKER-USER** es el sitio reservado para que el administrador añada reglas
propias que docker respeta.

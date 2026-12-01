# 3. Forwarding: cómo hacer que el tráfico (y sus respuestas) pasen por N3

Este es el punto más delicado del testbed. Si falla, **las capturas parecen
correctas pero solo contienen media conversación**, y cualquier modelo
entrenado con ellas aprenderá algo que no existe en una red real.

Hay tres arreglos, todos en [`net/`](../net/). Todos son **idempotentes**
(ejecutarlos dos veces no rompe nada), **solo viven en memoria** (se pierden
al reiniciar el host o el contenedor) y tienen su script de vuelta atrás. El
supervisor los vuelve a aplicar automáticamente si desaparecen.

## 3.1. DOCKER-USER: que docker no descarte el tráfico

**Síntoma.** El generador envía tráfico a `192.168.100.2`, pero en N3 no
aparece nada.

**Causa.** Docker instala reglas de `iptables` que bloquean el tráfico
reenviado hacia redes que no reconoce. El tráfico hacia la red de las UEs
entra por el host y docker lo descarta sin avisar.

**Arreglo.** [`net/docker_user_accept.sh`](../net/docker_user_accept.sh)
añade dos reglas `ACCEPT` (origen y destino `UE_NET`) al principio de la
cadena `DOCKER-USER`.

**Comprobación.**

```bash
sudo iptables -L DOCKER-USER -v -n     # dos reglas arriba, con contadores > 0 si hay tráfico
```

## 3.2. El camino de respuesta: que las respuestas vuelvan por el túnel

**Síntoma.** En N3 se ven los paquetes que van hacia la UE (c2s), pero casi
ninguna respuesta (s2c). Por ejemplo, un `curl` a la UE funciona, pero en la
captura solo aparece la mitad de la conversación.

**Causa: enrutamiento asimétrico.** La UE (`nr_ue`) recibe el tráfico por el
túnel 5G y lo reenvía al servidor víctima (DNAT). El servidor responde a
`nr_ue`, que recibe la respuesta por `eth0` (la red docker). Para devolverla,
`nr_ue` consulta su tabla de rutas normal, cuya ruta por defecto sale por
`eth0`... y la respuesta se va **por fuera del 5G**:

```
  ANTES DEL ARREGLO
  atacante ──► host ──► UPF ══N3══► gNB ──► nr_ue (uesimtun0) ──DNAT──► víctima
                                                    ▲                        │
  atacante ◄───────────── host ◄──── eth0 ─────────┘◄───────── respuesta ───┘
                         (la respuesta NO pasa por N3: no se captura)

  DESPUÉS DEL ARREGLO
  atacante ──► host ──► UPF ══N3══► gNB ──► nr_ue (uesimtun0) ──DNAT──► víctima
  atacante ◄── host ◄── UPF ◄══N3══ gNB ◄── nr_ue (uesimtun0) ◄── respuesta ──┘
```

**Arreglo: enrutamiento por marca de conexión.** Linux lleva un registro de
cada conexión (*conntrack*) y permite asociarle una marca. El script
[`net/fix_reply_path.sh`](../net/fix_reply_path.sh) hace tres cosas dentro
de `nr_ue`:

```bash
# 1. Marca (0x1) toda conexión que ENTRA por el túnel
iptables -t mangle -A PREROUTING -i uesimtun0 -j CONNMARK --set-mark 0x1
# 2. Cuando llega la RESPUESTA de esa conexión por eth0, recupera su marca
iptables -t mangle -A PREROUTING -i eth0 -m conntrack --ctdir REPLY -j CONNMARK --restore-mark
# 3. Los paquetes marcados usan la tabla de rutas del túnel
ip rule add pref 100 fwmark 0x1 lookup rt_uesimtun0
```

Resultado: la respuesta a una conexión que vino del 5G vuelve por el 5G. Las
conexiones que no tienen nada que ver con el túnel no se marcan y siguen
saliendo por `eth0` como siempre.

**Comprobación.**

```bash
docker exec nr_ue ip rule | grep "fwmark 0x1"          # la regla existe
docker exec nr_ue iptables -t mangle -L PREROUTING -v -n # contadores crecen con tráfico
# En una captura de N3, contar paquetes que SALEN de la UE (respuestas):
tshark -r captura.pcap -Y gtp -T fields -e ip.src | awk -F, '{print $NF}' | grep -c 192.168.100.2
```

En nuestras pruebas, con un flood de origen falsificado, las respuestas
capturadas en N3 pasaron de 6 a 67 tras aplicar el arreglo, y el `curl` a la
UE siguió funcionando.

**Atención.** Las reglas se pierden si `nr_ue` se reinicia. El supervisor las
comprueba cada minuto y las reaplica, y deja constancia en
`$SAURON_ROOT/capture/supervisor.log` («fix de respuesta reaplicado»).

## 3.3. La ruta de subida: la UE como atacante

**Objetivo.** Que un generador externo pueda lanzar ataques **desde** la UE
(tráfico de subida), atravesando N3 en el sentido UE → UPF.

**El problema.** Un generador externo no está dentro de la UE. Hay que
conseguir que su tráfico entre en `nr_ue` y salga por el túnel como si lo
hubiera originado la propia UE.

**Arreglo.** [`net/uplink_path.sh`](../net/uplink_path.sh):

```
 generador (192.168.200.2, gw 192.168.200.1)
   │  VLAN/red del host
   ▼
 host: eth0 tiene 192.168.200.1 ──(tabla 200)──► nr_ue (172.22.0.24)
   │  ip rule: from 192.168.200.0/24 iif eth0 -> tabla 200
   ▼
 nr_ue: ip rule from 192.168.200.0/24 -> tabla del túnel
        SNAT 192.168.200.x -> 192.168.100.2   (parece tráfico de la UE)
   │
   ▼
 uesimtun0 ══N3══► UPF ──► red de datos ──► servidor destino
```

1. En el host, la interfaz `HOST_IF` recibe la IP del gateway
   (`UPLINK_GW_CIDR`) para que el generador pueda usarla como puerta de enlace.
2. Una tabla de rutas propia (`UPLINK_TABLE`) envía ese tráfico a `nr_ue`.
3. `DOCKER-USER` acepta la red `UPLINK_NET`.
4. Dentro de `nr_ue`, otra regla envía ese tráfico por el túnel y un **SNAT**
   cambia su IP de origen por la de la UE.

**Consecuencias que verás en los datos.**

- En el informe del generador, la UE atacante aparece con su IP propia
  (`192.168.200.x`), no con `192.168.100.2`. Por eso el etiquetador recibe
  `UE_ALIASES` para traducirla.
- El UPF hace MASQUERADE al salir hacia la red de datos: el servidor destino
  ve como origen la IP del host, no la de la UE.
- El UPF fragmenta los paquetes que superan la MTU del túnel. En un run de
  subida, una gran parte de las tramas de N3 pueden ser fragmentos IP; el
  etiquetador los trata (ver [05_etiquetado.md](05_etiquetado.md)).

**Error habitual.** Si el generador está en una VLAN y su perfil de red no
lleva esa VLAN, su tráfico no llega al host y en N3 no aparece nada. Comprueba
con `tcpdump -i eth0 net 192.168.200.0/24` en el host.

Para que el supervisor mantenga esta ruta, crea el fichero
`config/ENABLE_UPLINK`.

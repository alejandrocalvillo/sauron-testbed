# 7. Operación y resolución de problemas

## 7.1. Comprobación diaria (1 minuto)

```bash
bash net/status.sh                                   # todo en [OK]
tail -5 $SAURON_ROOT/capture/supervisor.log          # latidos recientes, sin ALERTA
ls -lt $SAURON_ROOT/raw/cta_capture | head -3        # el último segmento es de hace < 10 min
tail -5 $SAURON_ROOT/label/watcher.log               # sin ERROR
```

## 7.2. Lanzar un run de CyberFlood

1. Comprueba el estado (7.1).
2. En CyberFlood, en la configuración del plan del assessment, pon
   **Packet Capture Behavior = All** (guarda un PCAP por escenario en el
   propio equipo, útil para verificar).
3. Elige la táctica MITRE y lánzalo.
4. Al terminar, descarga el informe CSV (y, si quieres, los PCAP por
   escenario) y déjalos en `$SAURON_ROOT/incoming/<run>/`, con `tactic.txt`.
5. Comprueba el resultado en `$SAURON_ROOT/labeled/<run>/.done`.

Nombra los runs con fecha y descripción (`2026-11-17_uplink_discovery`):
el nombre de la carpeta es el identificador del run en todo el sistema.

## 7.3. Después de reiniciar la máquina

```bash
bash capture/install_supervisor.sh
```

El supervisor reaplica los arreglos de red y relanza la captura. Si el núcleo
5G no arranca solo, levántalo antes (depende del despliegue).

## 7.4. Problemas frecuentes

| Síntoma | Causa probable | Qué hacer |
|---|---|---|
| En N3 casi no hay paquetes que salgan de la UE (respuestas). | Falta el arreglo del camino de respuesta (p. ej. tras reiniciar `nr_ue`). | `bash net/fix_reply_path.sh`; comprueba que el supervisor está vivo. |
| El generador envía, pero en N3 no aparece nada. | `DOCKER-USER` descarta el tráfico, o falta la ruta del host hacia la red de las UEs. | `bash net/docker_user_accept.sh`; `ip route get 192.168.100.2`. |
| Run de subida con 0 tramas en N3. | El tráfico del generador no llega al host (VLAN o gateway mal configurados en el generador) o falta la ruta de subida. | `sudo tcpdump -i eth0 net 192.168.200.0/24`; `bash net/uplink_path.sh`. |
| `net/status.sh` dice que el túnel no tiene IP. | La sesión PDU de la UE se ha caído. | Reinicia la UE/gNB según tu despliegue y vuelve a aplicar los arreglos. |
| `$'\r': command not found` al ejecutar un script. | El fichero tiene finales de línea de Windows (CRLF). | `sed -i 's/\r$//' script.sh`. El `.gitattributes` del repositorio lo evita al clonar. |
| `sudo: a terminal is required` en el log. | `sudo` pide contraseña y el supervisor no puede escribirla. | Configura la regla de sudoers de [02_instalacion.md](02_instalacion.md). |
| `ERROR etiquetando <run> (rc=137)` en `watcher.log`. | El proceso se ha quedado sin memoria (run muy grande). | Asegúrate de que se usa `label_big.py` (el watcher lo hace para runs nuevos); libera memoria. |
| «no hay segmentos en la ventana del run». | La captura no estaba en marcha durante el run, o la hora del CSV no coincide con la del host. | Revisa `supervisor.log` y la zona horaria del informe; sincroniza los relojes con NTP. |
| Muchos escenarios del informe sin tráfico en `aggregate.csv`. | Escenarios que apuntan a IPs o puertos que el servidor víctima no ofrece. | Es esperable; revisa la configuración de servidores del generador. |
| `ALERTA: poco disco libre`. | Capturas acumuladas. | Mueve capturas antiguas a otro almacenamiento. **No las borres** sin copia: son la verdad de referencia. |
| El supervisor desaparece. | Reinicio de la máquina o `screen` cerrado. | `bash capture/install_supervisor.sh`. |

## 7.5. Buenas prácticas

- **Nunca borres PCAPs crudos** sin una copia: el CSV etiquetado es una vista
  resumida y no permite reconstruir el tráfico.
- Antes de modificar un script, prueba el cambio sobre una copia de un run ya
  etiquetado (`--out /tmp/prueba`) y compara el `.done` con el original.
- No ejecutes `pkill -f` con patrones amplios por SSH: puede coincidir con la
  propia sesión y cortarla. Usa `screen -S <nombre> -X quit`.
- Documenta cada run (fecha, generador, configuración) junto a sus ficheros en
  `incoming/<run>/`.

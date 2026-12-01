# Documentación de sauron-testbed

Esta documentación está pensada para alguien que llega nuevo al proyecto (por
ejemplo, un alumno de TFG o TFM) y tiene que poner en marcha o modificar el
sistema. No se asume experiencia previa con 5G ni con seguridad de redes.

## Orden de lectura recomendado

1. **[01_conceptos.md](01_conceptos.md)** — el vocabulario mínimo: qué es una
   UE, el UPF, la interfaz N3, GTP-U, un PCAP, un flujo... Si ya conoces la
   arquitectura 5G, puedes saltarlo.
2. **[02_instalacion.md](02_instalacion.md)** — qué necesita la máquina, cómo
   rellenar `config/testbed.env` y qué permisos hacen falta.
3. **[03_forwarding.md](03_forwarding.md)** — el problema más sutil del
   testbed: por qué, sin arreglos, se pierden las respuestas y cómo se
   corrige. Léelo aunque no vayas a tocar la red: explica qué verás en las
   capturas.
4. **[04_captura.md](04_captura.md)** — cómo funciona la captura continua y el
   supervisor que mantiene todo vivo.
5. **[05_etiquetado.md](05_etiquetado.md)** — cómo se decide a qué ataque
   pertenece cada paquete y qué ficheros se obtienen.
6. **[06_generadores.md](06_generadores.md)** — experimentos reproducibles con
   floods y con tráfico normal.
7. **[07_operacion.md](07_operacion.md)** — el día a día: lanzar un run,
   comprobar que todo funciona y resolver los problemas habituales.

## Convenciones

- `$SAURON_ROOT` es la carpeta de datos (por defecto `~/sauron_corpus`).
- Los comandos que empiezan por `docker exec nr_ue ...` se ejecutan dentro del
  contenedor de la UE; el resto, en el host.
- «c2s» = de cliente a servidor; «s2c» = de servidor a cliente.
- Bajada (*downlink*) = tráfico que va hacia la UE. Subida (*uplink*) =
  tráfico que sale de la UE.

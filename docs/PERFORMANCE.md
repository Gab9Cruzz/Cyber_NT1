# Rendimiento (D-10)

**Objetivo D-10:** con 2.000 paquetes/s sostenidos durante 60 s, el proceso del agente debe usar
de media **≤ 15 % de un núcleo**, **≤ 150 MB de RSS** y perder **≤ 1 %** de los paquetes.

## Resultado (2026-12-11)
Equipo: Intel Core i5-4310U (2 núcleos / 4 hilos, 2014), Windows 10 Pro, Python 3.12.5, Redis 7
en Docker dentro de WSL2. Datos en bruto: [benchmarks/agent_raw.json](benchmarks/agent_raw.json)
y [benchmarks/agent_scapy.json](benchmarks/agent_scapy.json).

| Métrica (60 s a 2.000 pps, 120.000 paquetes) | Ruta anterior (Scapy) | **Ruta actual** | Objetivo |
|---|---|---|---|
| CPU media del proceso | 61,1 % | **9,0 %** | ≤ 15 % ✅ |
| CPU p95 / máxima | 86,3 % / 92,6 % | 13,8 % / 15,6 % | — |
| RSS máximo | 115,0 MB | **96,6 MB** | ≤ 150 MB ✅ |
| Paquetes perdidos | 0 (0 %) | **0 (0 %)** | ≤ 1 % ✅ |
| Cola máxima / retraso al vaciar | 1.459 / 0,53 s | 76 / 0,52 s | — |

La CPU se expresa en porcentaje de **un** núcleo (100 % = un núcleo entero).

## Qué cambió
La primera medición (ruta anterior) **no cumplía** el objetivo: 61 % de CPU. El perfil por paquete
mostró dónde estaba el coste:

| Paso por paquete | Antes | Después |
|---|---|---|
| Disección de Scapy (en el hilo del sniffer) | 226 µs | eliminada en el caso común |
| Extracción de metadatos | 84 µs | 11,6 µs (`app/capture/fastparse.py`) |
| Serialización JSON del evento | 26 µs | 12,9 µs (sin `dataclasses.asdict`) |
| Publicación en Redis (XADD en pipeline de 500) | ~36 µs | ~36 µs |

Tal como preveía D-01, se sustituyó la disección completa por un parser ligero de bytes
(D-20). El socket de libpcap/Npcap entrega tramas sin diseccionar (`recv_raw`) y `fastparse` lee
con `struct` solo las cabeceras necesarias. Cualquier caso poco común (fragmentos, cabeceras de
extensión IPv6, DHCP, DNS sobre TCP, otros ethertypes, tramas truncadas) se delega en el parser
de Scapy, así que el resultado es **idéntico**: `tests/test_fastparse.py` lo comprueba con los
393 paquetes de los fixtures y 36 casos límite.

## Metodología
`backend/benchmarks/agent_load.py` (ejecutable por cualquiera, con la infraestructura levantada):
```powershell
cd backend
.\.venv\Scripts\python.exe benchmarks\agent_load.py --rate 2000 --duration 60 --mode raw
.\.venv\Scripts\python.exe benchmarks\agent_load.py --mode scapy   # ruta anterior, para comparar
```
- Un hilo "lector" entrega tramas reales (la mezcla de los cuatro pcaps de `tests/fixtures`: TCP,
  UDP, DNS, TLS con SNI, HTTP, ICMP, ARP, IPv6) a tasa fija a la **misma cola acotada** que usa
  `LiveCaptureSource`, por el mismo método. En modo `scapy` el hilo además disecciona cada trama
  como hacía `AsyncSniffer`.
- El `CaptureAgent` real interpreta, agrupa en lotes de 500 y publica en el **Redis real**, en un
  stream aparte (`ns:bench:events`) que se borra al terminar.
- `psutil` muestrea CPU y RSS del proceso cada segundo. Pérdida = enviados − publicados (`XLEN`),
  donde también cuentan los descartes por cola llena.
- Código de salida 0 solo si se cumplen los tres criterios.

## Prueba con tráfico real (2026-12-11)
Sin Npcap en el equipo de Windows, la captura real se probó en **Linux (WSL2, kernel real, red
NAT del propio equipo)**: el agente en un contenedor con un único permiso, `NET_RAW`
(`--cap-drop ALL --cap-add NET_RAW`), capturando `eth0` mientras se navegaba y se descargaba un
fichero de prueba público; API, worker, PostgreSQL y Redis en una pila Docker aislada, borrada al
terminar. Equipo: el mismo i5-4310U; la máquina virtual tiene 2 núcleos y comparte CPU con la
descarga TLS, el worker y Redis.

**Lo que se vio:** las cinco webs visitadas aparecen identificadas por DNS y por el SNI de TLS,
además de ICMP, ARP y NTP. Sin paquetes malformados.

**Fallos que solo aparecieron con tráfico real (corregidos, D-28):**
1. **Pérdidas invisibles en el kernel.** Scapy abre el socket con un buffer de 64 KB (128 KB
   efectivos). La tarjeta agrupa segmentos TCP en tramas de ~15 KB (GRO), caben pocas, y el
   kernel descartaba el **10,8 %** de las tramas de una descarga sin que nadie lo supiera (medido
   con `PACKET_STATISTICS`). Ahora el buffer es de 8 MB y el agente lee los descartes del kernel
   (Linux) o del driver (`pcap_stats`, Npcap) cada segundo, los suma a «descartados» y avisa en el
   log.
2. **Convoy del GIL.** Con el consumidor ocupado, el hilo lector esperaba hasta 5 ms para
   recuperar el GIL tras cada lectura (~200 tramas/s): al arrancar cada descarga se perdía el
   **17-25 %**. Con un intervalo de cambio de 0,5 ms en el proceso del agente: **0,6-4,5 %**
   (5 arranques de descarga por medición, repetido).
3. **Memoria de la cola sin tope real.** 50.000 tramas de hasta 64 KB podían ser ~3 GB; ahora la
   cola también está limitada a 32 MB.

**Resultado final (agente recién arrancado):**

| Escenario | Tramas/s | CPU media / máx. | Memoria máx. | Pérdidas |
|---|---|---|---|---|
| A: descarga a 5 MB/s, 60 s | ~500 (agrupadas) | **4,8 % / 9,6 %** | **94 MiB** | **0** |
| B: descarga sin límite (25 MB/s), 40 s | ~2.300 + ráfagas de ~8.000 | 19,9 % / 87,5 % | 131 MiB | 24,6 %, contadas y avisadas |

En A, los bytes registrados (338,5 MB) cuadran con los de la interfaz (352,3 MB menos ~15,7 MB de
cabeceras que la agrupación elimina). B supera unas 4 veces la tasa de diseño en un portátil de 2
núcleos compartido: el objetivo ahí es que la memoria quede acotada y que la pérdida **se vea**,
no que no exista. Coste medido por trama en Linux: ~27 µs de lectura en Scapy + ~12 µs de
análisis + ~13 µs de serialización + publicación en Redis.

**Pendiente:** repetir en Windows con Npcap (P-03): el buffer allí lo fija el driver (1 MB por
defecto) y la lectura de descartes por `pcap_stats` solo se ha probado con un doble de prueba
(en la revisión se detectó y corrigió que leía el atributo equivocado del socket de Npcap).

## Límites de la medición (léelos)
- **El benchmark sintético no incluye la lectura de la tarjeta.** Eso lo cubre la prueba con
  tráfico real de arriba (en Linux). En Windows falta medir con Npcap (P-03); las pérdidas del
  driver ya se leen con `pcap_stats` y se publican.
- La mezcla de tráfico es la de los fixtures (paquetes pequeños, mucho DNS). Con tráfico de
  paquetes grandes el coste por paquete es parecido: solo se leen cabeceras.
- Las cifras varían entre ejecuciones (±3 puntos de CPU observados en ventanas de 10 s).

## Worker
La misma herramienta mide la capacidad de CPU del worker (flujos, estadísticas y las 7 reglas de
detección por paquete), **sin base de datos**: entre 25.000 y 39.000 eventos/s en el mismo equipo,
más de 10 veces la tasa objetivo. La revisión de rendimiento encontró que la regla de escaneo de
puertos recalculaba toda su ventana en cada paquete (coste O(ventana) por paquete): con la mezcla
de prueba el worker no pasaba de ~420 eventos/s, y durante un escaneo real habría saturado la CPU
justo cuando más falta hace. Ahora es incremental (D-21).

### Worker con PostgreSQL (2026-12-11)
`backend/benchmarks/worker_load.py` mide el `StreamWorker` real de punta a punta: lee del Redis real
(un stream aparte), aplica flujos, estadísticas y reglas, y persiste en el **PostgreSQL real**, en
una base temporal (`ns_bench`) que se crea y se borra. Encola 120.000 eventos (60 s de tráfico a
2.000 pps) y cronometra hasta que el grupo de consumidores no tiene nada pendiente. Datos en bruto:
[benchmarks/worker_postgres.json](benchmarks/worker_postgres.json).

| Métrica | Resultado |
|---|---|
| Eventos procesados y persistidos | 120.000 en 13,0 s |
| Capacidad | **9.201 eventos/s = 4,6 veces** la tasa objetivo |
| CPU media / RSS máximo | 65,4 % de un núcleo / 181 MB |
| Flujos persistidos | 30.572; bytes persistidos = bytes enviados ✅ |

Dos arreglos salieron de esta medición:
- **Inserción de flujos 7 veces más rápida.** El `insert` del ORM agrupa las filas según qué
  columnas van a `NULL` y emitía ~100 sentencias por lote; ahora es una sola inserción de Core.
- **`redis[hiredis]`**: el protocolo de Redis se interpreta en C en lugar de Python.

```powershell
cd backend
.\.venv\Scripts\python.exe benchmarks\worker_load.py --rate 2000 --duration 60
```

### Importar un pcap
`python -m app.worker --pcap` usa también el parser ligero (con la misma red de seguridad: lo
poco común pasa por Scapy). Solo el análisis de paquetes: **58.458 paquetes/s frente a 2.802**
con la disección completa de Scapy (×20,9), en un pcap de 51.090 paquetes. Las pruebas comprueban
que los eventos son idénticos con pcap, pcapng, marcas en nanosegundos y enlace IP sin Ethernet.

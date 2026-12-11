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

## Límites de la medición (léelos)
- **No incluye el driver Npcap ni la lectura de la tarjeta.** No hay Npcap instalado en el
  equipo de medida (P-03). En una captura real se suma el coste de `pcap_next_ex` en el hilo
  lector (código en C, del orden de pocos µs por paquete) y las pérdidas propias del driver, que
  Npcap no comunica a Scapy. Cuando Npcap esté instalado conviene repetir una medición con
  tráfico real (p. ej. una descarga grande) observando el agente con el Administrador de tareas.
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

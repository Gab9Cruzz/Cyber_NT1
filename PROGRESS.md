# Progreso

Última actualización: 2026-12-11 (cierre de la Fase 10)

Leyenda: **validado** (ejecutado con resultado real) · **parcialmente validado** (falta una parte,
indicada) · **implementado** (código hecho, sin validación real) · **pendiente**.

## Estado general
| Fase | Estado | Qué falta |
|---|---|---|
| 1. Arquitectura y entorno | validado | — |
| 2. Motor de captura | parcialmente validado | captura en vivo con Npcap real (P-03) |
| 3. Normalización, flujos y persistencia | validado | — |
| 4. Estadísticas de consumo | validado | — |
| 5. Motor de detección | validado | — |
| 6. API y tiempo real | validado | — |
| 7. Dashboard | parcialmente validado | revisión visual en navegador (P-08) |
| 8. Historial, retención y exportación | validado | — |
| 9. Inteligencia e informes | validado | — |
| 10. Pruebas, optimización y documentación | validado salvo CI en GitHub (se valida en el primer push, P-09) | ver abajo |

Suite actual: backend **197 pruebas** (ruff, `ruff format`, mypy strict sin errores), frontend
**20 pruebas** (oxlint, `tsc -b`, build). Ejecutada en Windows y en contenedores Linux limpios
(`python:3.12-slim` con PostgreSQL real y tshark 4.4.19; `node:24-slim`): todo en verde, 0 saltadas.

## Detalle por fase
### Fase 1: Arquitectura y entorno — validado
- Plan y decisiones D-01 a D-15 aprobados (2026-12-08). Docker Engine en WSL instalado (P-02).
- `scripts/infra.ps1 up|status|down`: PostgreSQL 16 y Redis 7 `healthy` en `127.0.0.1` (D-17).

### Fase 2: Motor de captura — parcialmente validado
- Agente con fuentes `LiveCaptureSource` (Npcap/libpcap) y `PcapFileSource`; publicación por lotes
  en Redis Stream `ns:events:v1`; estado en Redis; mensajes claros sin Npcap o sin permisos
  (código 2); reintento si la interfaz cae.
- Validado con los pcaps deterministas de `tests/fixtures` (conteos exactos) y pruebas de fallo
  de interfaz y permisos. **Pendiente:** captura en vivo real (no hay Npcap, P-03).
- Fase 10: la ruta en vivo usa ahora `recv_raw` + parser ligero (D-20).

### Fase 3: Normalización, flujos y persistencia — validado
- Evento versionado (`PacketEvent`, v1), flujos bidireccionales, clasificación local/Internet
  (RFC 1918, link-local, multicast, ULA), inventario con OUI y nombres DHCP/mDNS.
- Migraciones Alembic 0001–0004 aplicadas desde cero en PostgreSQL real (prueba `integration`).

### Fase 4: Estadísticas — validado
- Totales por dispositivo, IP, protocolo y servicio **idénticos a tshark** sobre los mismos pcaps
  (oráculo `tests/fixtures/tshark_oracle.py`); series minuto/hora/día/semana/mes; ranking; picos.

### Fase 5: Detección — validado
- 7 reglas por paquete o flujo (escaneo, beaconing, volumen, DNS, IOC, dispositivo nuevo, destino
  inesperado), correlación para "Malicioso confirmado" (D-18) y línea base (Fase 9), cada una con
  prueba positiva y negativa. Explicaciones por plantilla desde la evidencia.

### Fase 6: API y tiempo real — validado
- REST `/api/v1/*` documentado en OpenAPI, WebSocket `/ws/live`, JWT, bind `127.0.0.1`,
  pruebas de integración de todos los endpoints protegidos.

### Fase 7: Dashboard — parcialmente validado
- Nueve secciones con datos reales, tema SOC oscuro, responsive, estados de carga/vacío/error,
  paleta validada para daltonismo y contraste. Validado con pruebas, build y una prueba de extremo
  a extremo contra la API real. **Pendiente:** revisión visual en navegador (P-08).

### Fase 8: Historial, retención y exportación — validado
- Retención configurable por granularidad con borrado por lotes; filtros y paginación;
  exportación CSV/JSON/PDF verificada con archivos reales (4 conjuntos × 3 formatos).

### Fase 9: Inteligencia e informes — validado
- Líneas base EWMA y alerta de desviación (D-24); informe diario JSON + PDF; IA opcional
  desactivada por defecto con anonimización (D-23), probada una vez con Gemini real.

### Fase 10: Pruebas, optimización y documentación
| Elemento | Estado | Evidencia |
|---|---|---|
| Suite completa en verde | validado | 220 + 20 pruebas en Windows; 197 + 20 también en Linux (CI de GitHub en verde) |
| Objetivo de recursos D-10 | validado (con límite) | 9,0 % CPU, 96,6 MB, 0 % pérdida a 2.000 pps durante 60 s; sin el driver Npcap (docs/PERFORMANCE.md) |
| Revisión de rendimiento | validado | agente 61 % → 9 % (D-20); worker ~420 → >25.000 eventos/s (D-21); serialización ×2 |
| Revisión de seguridad | validado | SECURITY.md; defensa contra DNS rebinding añadida; `pip-audit` y `npm audit` sin hallazgos |
| README, LICENSE (MIT), SECURITY.md, CONTRIBUTING.md, docs/SETUP.md | validado | revisados contra el código |
| CI en GitHub Actions | validado | primera ejecución en GitHub en verde (commit 401d086); el trabajo `docker` nuevo se valida en el próximo push |
| Worker con PostgreSQL a 2.000 eventos/s | validado | 9.201 eventos/s (×4,6), bytes persistidos exactos (docs/PERFORMANCE.md) |
| Importación de pcap con el parser ligero | validado | ×20,9 en el análisis; eventos idénticos en pcap, pcapng, ns y DLT_RAW |
| Cambio de contraseña invalida sesiones | validado | `token_version` (D-22), migración 0005, pruebas de API y frontend |
| La API sirve la web con CSP | validado | pruebas + Chromium real: 9 secciones sin violaciones de CSP (D-27) |
| Perfil Docker de API/worker | validado | imagen construida y pila arrancada en un proyecto aislado: migraciones, API sana, worker, informes compartidos (D-27) |
| Captura con tráfico real | validado en Linux (WSL2); Windows pendiente de Npcap (P-03) | 0 pérdidas, 4,8 % CPU y 94 MiB a 5 MB/s; tres fallos encontrados y corregidos (D-28) |
| Revisión visual automática | validado | 18 capturas (escritorio y móvil); diseño pendiente de tu revisión (P-08) |
| Auditoría final | validado | ver "Depuración" |

### Depuración de la Fase 10 (hallazgos corregidos)
- **Zona horaria global:** las estadísticas diarias dependían del `.env` de quien ejecutaba; una
  prueba pasaba solo en este equipo. Detectado en Linux limpio; corregido (D-25).
- **Escaneo de puertos cuadrático** en el worker (D-21).
- **Pérdidas invisibles:** la cola de captura contaba descartes que nunca llegaban al estado del
  agente; ahora se publican y el Monitor los muestra.
- **Longitud de paquete:** sin `wirelen`, `parse_packet` usaba la longitud reconstruida por Scapy
  (IGMP crece de 42 a 46 bytes); ahora usa los bytes recibidos.
- **Interfaz caída sin detectar en la nueva ruta en vivo:** Scapy convierte el error de
  `pcap_next_ex` en una lectura vacía; el lector habría girado en vacío sin avisar. Ahora espera,
  comprueba si la interfaz existe y lanza `InterfaceError` (el agente reintenta). Probado con un
  socket simulado; con Npcap real, pendiente (P-03).
- **CI:** el paso de `pip-audit` habría fallado por el pip antiguo de la imagen; se actualiza
  pip antes de instalar (verificado en contenedor).
- **Conexiones SQLite sin cerrar** en las pruebas de la API (avisos `ResourceWarning`).
- Prueba del WebSocket reforzada: exige el código 1008 (antes aceptaba cualquier desconexión).
- Código muerto eliminado (`Flow.syn_only`, `llm_available`); ruta OAuth de Swagger corregida.
- pip del venv actualizado (tenía avisos de seguridad; no es dependencia del proyecto).
- **Inserción de flujos lenta:** el `insert` del ORM partía cada lote en ~100 sentencias según
  las columnas nulas; ahora es una inserción de Core (×7).
- **Dashboard en móvil más ancho que la pantalla** (461 px en 390): un grid sin columnas
  explícitas se ensanchaba con el nombre largo de un dispositivo. Corregido en 4 grids.
- **`HEAD` a la web devolvía 405**; ahora 200.
- **Con tráfico real:** pérdidas del kernel invisibles (10,8 %) por el buffer de 64 KB de Scapy;
  convoy del GIL que perdía el 17-25 % al arrancar cada descarga; cola sin tope de memoria con
  tramas agrupadas. Corregidos y medidos (D-28). El agente ahora también cuenta y avisa de los
  descartes del kernel o del driver.
- **CLAUDE.md:** el comando de rendimiento tenía un carácter de control (`\a` → BEL).

## Incidencias registradas
- Logs con acentos corruptos al redirigir stderr en Windows (cp1252): se fuerza UTF-8.
- `httpx` obsoleto para el TestClient de Starlette: sustituido por `httpx2`.
- TypeScript 7 + oxlint en lugar de ESLint: D-15 (P-06 sin respuesta).
- Un script de actualización de estados truncó `IMPLEMENTATION_PLAN.md` (Fase 1); restaurado.
- Fase 10: una emulación del CI usó un paquete del repositorio obsoleto (bash de WSL en lugar de
  Git Bash); detectado al depurar y repetido con el paquete correcto.

## Bloqueos y pendientes externos
Ver `PENDIENTES.md`: P-03 (Npcap), P-07 (rotar la clave de Gemini), P-08 (revisión visual),
P-09 (primer CI en GitHub) y los opcionales P-01, P-04, P-05, P-06.

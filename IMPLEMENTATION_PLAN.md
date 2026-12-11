# Plan de implementación: NetSentinel

Proyecto de **Nivel 3**. Cada fase requiere conformidad antes de implementarse y termina con el
cierre definido en `docs/PROMPT_MAESTRO.md`. Decisiones en `DECISIONS.md`; estado real en `PROGRESS.md`.

> Estado (2026-12-11): las diez fases están implementadas. Validación por fase en `PROGRESS.md`;
> lo que depende del usuario (Npcap, revisión visual, primer CI en GitHub) en `PENDIENTES.md`.

## Arquitectura (propuesta)

```
                    WINDOWS 10 (host)                                   WSL2 Ubuntu 22.04
 ┌──────────────────────────────────────────────────────────┐   ┌───────────────────────────┐
 │  [Agente de captura]  (elevado, único con Npcap)          │   │  Docker Engine            │
 │   Scapy + Npcap ── Wi-Fi / pcap                           │   │  ┌─────────────────────┐  │
 │   cabeceras → evento de paquete (sin payload)             │──────▶│ Redis 7 (Streams,  │  │
 │                                                          │ localhost │  Pub/Sub)         │  │
 │  [Worker]  (usuario normal)                               │◀─────┤ └─────────────────────┘  │
 │   flujos · local/Internet · dispositivos · estadísticas   │   │  ┌─────────────────────┐  │
 │   detección y alertas · rollups                           │──────▶│ PostgreSQL 16       │  │
 │                                                          │   │  └─────────────────────┘  │
 │  [API FastAPI] 127.0.0.1:8000  (usuario normal)           │◀─────  (puertos en 127.0.0.1) │
 │   REST /api/v1 · WebSocket /ws/live · auth JWT            │   └───────────────────────────┘
 │                     ▲                                     │
 │  [Frontend React] Vite :5173 ── navegador                 │
 └──────────────────────────────────────────────────────────┘
```

Flujo de datos:
1. **Agente** captura (o lee un pcap) y extrae metadatos: tiempo, interfaz, MACs, IPs, puertos,
   protocolo, tamaño, flags TCP, dirección (entrante/saliente/local), y DNS/SNI cuando aplica.
2. Publica lotes en **Redis Stream** `ns:events:v1` (esquema versionado).
3. **Worker** (consumer group) agrega paquetes en flujos, clasifica local/Internet, mantiene el
   inventario de dispositivos, calcula estadísticas, ejecuta reglas de detección y persiste en
   **PostgreSQL**; publica métricas en vivo por Pub/Sub.
4. **API** sirve REST (histórico, consultas, exportación) y WebSocket (métricas en vivo).
5. **Dashboard** consume solo la API.

Alcance de visibilidad inicial: `host_local` (D-04).

## Fases (alto nivel)

| Fase | Contenido | Criterios de aceptación (sí/no) | Estado |
|---|---|---|---|
| 1 | Arquitectura y entorno | Ver detalle abajo | validado |
| 2 | Motor de captura | Lista interfaces; captura en vivo y emite eventos con IP, puertos, protocolo, tamaño y dirección; procesa pcaps de `tests/fixtures/` con conteos exactos; mensaje claro sin permisos; caída de interfaz registrada sin tumbar el sistema; publicación en Redis Stream | parcialmente validado (vivo: P-03) |
| 3 | Normalización, flujos y persistencia base | Esquema de evento versionado; flujos; clasificación local/Internet (RFC 1918, link-local, multicast, IPv6 ULA); inventario de dispositivos (IP, MAC, OUI, nombre visible); migraciones desde cero | validado |
| 4 | Estadísticas de consumo | Totales por dispositivo, IP, protocolo y servicio idénticos a tshark sobre el mismo pcap; series hora/día/semana/mes; ranking; picos | validado |
| 5 | Motor de detección | Una regla por comportamiento con prueba positiva y negativa; alertas con todos los campos; "Malicioso confirmado" solo con evidencia corroborada | validado |
| 6 | API y tiempo real | OpenAPI; WebSocket en vivo; autenticación; bind 127.0.0.1; pruebas de integración | validado |
| 7 | Dashboard | 9 secciones con datos reales; tema SOC oscuro; responsive; estados carga/vacío/error | parcialmente validado (visual: P-08) |
| 8 | Historial, retención y exportación | Retención configurable; rollups; consultas paginadas con filtros; CSV/JSON/PDF verificados | validado |
| 9 | Inteligencia e informes | Líneas base y anomalías; explicaciones desde evidencia; informe diario; LLM opcional apagado | validado |
| 10 | Pruebas, optimización y documentación | Suite en verde; objetivo D-10 medido; revisión de seguridad y rendimiento; README, LICENSE, SECURITY.md, CONTRIBUTING.md, CI; auditoría final | validado (CI en GitHub: P-09) |

Sin cambios en el orden propuesto: es correcto que la persistencia (3) preceda a estadísticas (4)
y detección (5), y la API (6) al dashboard (7).

Requisitos externos por fase (los instala el usuario):
- Fase 1: Docker Engine en WSL Ubuntu (comandos en T-03).
- Fase 2: Npcap (modo restringido a administradores, D-05).
- Fase 4: Wireshark/tshark (oráculo de validación, D-11).

---

## Fase 1: Arquitectura y entorno (detalle)

Criterios de aceptación de la fase (sí/no):
- [x] Plan y decisiones aprobados (2026-12-08).
- [x] `docker compose up -d` levanta PostgreSQL y Redis en estado `healthy`, accesibles desde Windows en `127.0.0.1` (con `scripts/infra.ps1`, D-17).
- [x] `GET /api/v1/health` devuelve 200.
- [x] El frontend compila (`npm run build`).
- [x] pytest, ruff, mypy, oxlint (D-15) y `tsc -b` se ejecutan sin errores.
- [x] `CLAUDE.md` contiene los comandos reales (actualizados en la Fase 10).

### T-01: Base del repositorio
- Nivel: 1
- Objetivo: archivos comunes del repositorio.
- Alcance: incluye `.gitignore` (Python, Node, `.env`, `logs/`, `reports/`, pcaps capturados fuera de fixtures), `.editorconfig`, `.gitattributes` (finales de línea LF, pcap binario), `.env.example` sin secretos, `README.md` mínimo, carpetas `config/`, `logs/`, `reports/`, `tests/fixtures/` con `.gitkeep`. Excluye LICENSE y documentación completa (Fase 10).
- Archivos: los listados.
- Resultado esperado: `git status` muestra solo archivos intencionados; `.env` ignorado.
- Validación: `git check-ignore .env logs/x.log` devuelve ambas rutas.
- Criterio de terminado: validación superada.
- Estado: validado
### T-02: Configuración de infraestructura (docker-compose)
- Nivel: 2
- Objetivo: PostgreSQL 16 y Redis 7 con healthchecks.
- Alcance: incluye `docker-compose.yml` con volúmenes nombrados, puertos publicados solo en `127.0.0.1`, credenciales desde `.env`, Redis con contraseña (`requirepass`) y AOF. Excluye contenedores de API/worker/frontend (Fase 10).
- Archivos: `docker-compose.yml`, `.env.example`.
- Resultado esperado: `docker compose config` válido.
- Validación: `docker compose config --quiet` (en WSL) sin errores.
- Criterio de terminado: validación superada.
- Estado: validado (infraestructura levantada y `healthy` desde la Fase 2)

### T-03: Docker Engine en WSL y arranque de la infraestructura
- Nivel: 2
- Objetivo: tener la infraestructura corriendo y accesible desde Windows.
- Alcance: incluye guía de instalación de Docker Engine en Ubuntu 22.04 (la ejecuta el usuario: requiere `sudo`, P-02), arranque y comprobación. Excluye cambios en `.wslconfig` (solo se informa del aviso, P-05).
- Archivos: `docs/SETUP.md`.
- Resultado esperado: ambos servicios `healthy`; puertos 5432 y 6379 alcanzables desde Windows.
- Validación: `wsl -d Ubuntu-22.04 -- docker compose ps` muestra `healthy`; `Test-NetConnection 127.0.0.1 -Port 5432` y `-Port 6379` con `TcpTestSucceeded: True`.
- Criterio de terminado: validación superada con salida real.
- Estado: validado (puerto de PostgreSQL 5433, D-17; guía en `docs/SETUP.md`)

### T-04: Esqueleto del backend y endpoint de salud
- Nivel: 2
- Objetivo: paquete `app` con la estructura acordada (D-14), configuración, logging y `/api/v1/health`.
- Alcance: incluye `backend/pyproject.toml` (deps + extra `dev`, config de ruff, mypy strict, pytest), `app/core/config.py` (pydantic-settings, prefijo `NS_`, `api_host=127.0.0.1` por defecto), `app/core/logging.py`, `app/api/v1/health.py`, `app/main.py` (factory de FastAPI), paquetes vacíos con docstring (`capture`, `analyzers`, `detection`, `analytics`, `database`, `models`, `services`, `worker`). Excluye conexión a BD/Redis (Fase 3/6).
- Archivos: `backend/**`.
- Resultado esperado: `GET /api/v1/health` → 200 `{"status":"ok","version":...}`.
- Validación: `pytest`, `ruff check .`, `ruff format --check .`, `mypy app tests`; y arranque real con uvicorn + petición HTTP.
- Criterio de terminado: todo sin errores; prueba de que el host por defecto es 127.0.0.1.
- Estado: validado

### T-05: Esqueleto del agente de captura y del worker
- Nivel: 1
- Objetivo: puntos de entrada de los dos procesos, sin lógica de captura todavía.
- Alcance: incluye `python -m app.capture --version` y `python -m app.worker --version` con su prueba mínima. Excluye Scapy y captura (Fase 2).
- Archivos: `backend/app/capture/__main__.py`, `backend/app/worker/__main__.py`, pruebas.
- Resultado esperado: ambos comandos imprimen la versión y salen con código 0.
- Validación: pytest + ejecución real de ambos comandos.
- Criterio de terminado: superado.
- Estado: validado

### T-06: Esqueleto del frontend
- Nivel: 2
- Objetivo: app Vite + React + TS + Tailwind v4 con la estructura `src/{components,pages,charts,services,hooks}` y tema oscuro base.
- Alcance: incluye oxlint (D-15), `tsconfig` strict, Vitest con una prueba mínima, proxy de Vite `/api` → `127.0.0.1:8000`, página que muestra el estado de `/api/v1/health`. Excluye las 9 secciones (Fase 7).
- Archivos: `frontend/**`.
- Resultado esperado: build de producción generado.
- Validación: `npm run lint`, `npm run typecheck`, `npm test`, `npm run build`.
- Criterio de terminado: todos sin errores.
- Estado: validado (linter: oxlint en lugar de ESLint, ver D-15)

### T-07: Comandos del proyecto y validación de la fase
- Nivel: 1
- Objetivo: `CLAUDE.md` con comandos reales y validación completa de los criterios de la Fase 1.
- Alcance: incluye actualizar `CLAUDE.md`, `PROGRESS.md` y el cierre de fase. Excluye CI (Fase 10).
- Archivos: `CLAUDE.md`, `PROGRESS.md`.
- Resultado esperado: cada criterio de la fase marcado con su evidencia real.
- Validación: ejecución de todos los comandos de `CLAUDE.md`.
- Criterio de terminado: todos los criterios en "sí" o justificados como "no ejecutado" con motivo.
- Estado: validado

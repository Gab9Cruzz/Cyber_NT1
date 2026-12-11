# NetSentinel

Monitoreo de tráfico, consumo de ancho de banda y detección de amenazas para **tu propia red o un
laboratorio autorizado**. Convierte lo que circula por la red en información comprensible:
quién consume, hacia dónde, con qué protocolos y si algo se comporta de forma sospechosa.

[![CI](https://github.com/Gab9Cruzz/Cyber_NT1/actions/workflows/ci.yml/badge.svg)](https://github.com/Gab9Cruzz/Cyber_NT1/actions/workflows/ci.yml)
Licencia MIT.

## Uso responsable
- Úsalo solo en redes propias o en laboratorios con autorización expresa.
- **No descifra tráfico ni guarda paquetes**: trabaja con metadatos (IP, puertos, tamaños,
  tiempos, nombres DNS, SNI de TLS, Host de HTTP). El contenido nunca se copia.
- Nada sale del equipo salvo que actives a propósito el resumen opcional por IA, que solo recibe
  agregados anonimizados (sin IP, MAC ni nombres de equipo).

## Qué hace
- **Captura** en vivo (Npcap en Windows, libpcap en Linux) o desde archivos pcap/pcapng.
- **Consumo**: subida y bajada por dispositivo, IP, protocolo y servicio; series por minuto,
  hora, día, semana y mes; rankings y picos. Las cifras coinciden con tshark sobre los mismos pcaps.
- **Inventario** de dispositivos (IP, MAC, fabricante, nombre anunciado por DHCP/mDNS).
- **Detección** por reglas con evidencia y confianza: escaneo de puertos, beaconing, volumen
  anómalo, DNS sospechoso, indicadores de amenaza (IOC), dispositivo nuevo, destino inesperado,
  desviación de la línea base y correlación. Clasificación *Normal / Sospechoso / Malicioso
  confirmado*; "malicioso" exige evidencia corroborada, nunca solo una IP o un puerto.
- **Dashboard** web oscuro con nueve secciones, métricas en vivo por WebSocket, gestión de alertas,
  historial de conexiones, informes diarios (JSON y PDF) y exportación CSV/JSON/PDF.

## Arquitectura
```
 Agente de captura (único con privilegios) ──▶ Redis Stream ns:events:v1 ──▶ Worker
   Npcap/libpcap o pcap · solo metadatos                                      flujos, estadísticas,
                                                                              detección, informes
                                                                                    │
 Navegador ◀── Dashboard React ◀── API FastAPI 127.0.0.1:8000 ◀── PostgreSQL ◀──────┘
              (Vite :5173)          REST + WebSocket /ws/live ◀── Redis Pub/Sub (en vivo)
```
PostgreSQL y Redis corren en Docker (dentro de WSL en Windows). El agente, el worker y la API son
procesos de Python separados: solo el agente necesita privilegios de red.
Detalle en [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) y decisiones en [DECISIONS.md](DECISIONS.md).

## Inicio rápido
Guía completa (Windows y Linux, requisitos, solución de problemas): [docs/SETUP.md](docs/SETUP.md).

```powershell
copy .env.example .env                      # y cambia las contraseñas "change-me"
.\scripts\infra.ps1 up                      # PostgreSQL + Redis en Docker (WSL)
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m app.database migrate
.\.venv\Scripts\python.exe -m app.api       # terminal 1: API (muestra la contraseña inicial una vez)
.\.venv\Scripts\python.exe -m app.worker    # terminal 2: worker
# terminal 3 (como administrador, requiere Npcap):
.\.venv\Scripts\python.exe -m app.capture --list-interfaces
.\.venv\Scripts\python.exe -m app.capture --interface "Wi-Fi"
cd ..\frontend; npm install; npm run dev    # http://127.0.0.1:5173
```
Sin Npcap puedes analizar capturas: `python -m app.worker --pcap captura.pcap`.

## Rendimiento
Agente a 2.000 paquetes/s sostenidos: **9 % de un núcleo, 97 MB, 0 % de pérdida** en un i5 de
4.ª generación (objetivo: ≤ 15 %, ≤ 150 MB, ≤ 1 %). Metodología y límites: [docs/PERFORMANCE.md](docs/PERFORMANCE.md).

## Documentación
| Documento | Contenido |
|---|---|
| [docs/SETUP.md](docs/SETUP.md) | Instalación, configuración y operación |
| [docs/PERFORMANCE.md](docs/PERFORMANCE.md) | Medición de recursos (D-10) |
| [SECURITY.md](SECURITY.md) | Modelo de seguridad y cómo informar de vulnerabilidades |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Cómo contribuir, comandos de validación |
| [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) | Arquitectura y fases |
| [DECISIONS.md](DECISIONS.md) | Decisiones técnicas (D-XX) |
| [PROGRESS.md](PROGRESS.md) | Estado real de cada fase |
| [PENDIENTES.md](PENDIENTES.md) | Acciones manuales pendientes |
| API | OpenAPI interactivo en `http://127.0.0.1:8000/api/docs` |

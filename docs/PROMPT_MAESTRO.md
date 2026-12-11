# Prompt maestro v2: NetSentinel (para Claude Code)

## Cómo usar este archivo

1. Crea la carpeta del repositorio `NetSentinel/` e inicializa git.
2. Copia tu "Manual de ingeniería para Claude Opus" a `docs/ENGINEERING_MANUAL.md`.
3. Pega la **Parte A** en `CLAUDE.md`, en la raíz del repositorio.
4. Abre Claude Code en **modo planificación** y envía la **Parte B** como primer mensaje.
5. Cuando una fase quede validada, usa la **Parte C** para pasar a la siguiente.

---

## Parte A: CLAUDE.md

Ver `CLAUDE.md` en la raíz del repositorio (copia exacta de esta parte).

---

## Parte B: Prompt inicial (Fase 1)

### Rol

Actúa como ingeniero senior de software especializado en ciberseguridad, análisis de redes, arquitectura de sistemas y desarrollo full stack. Además de construir, funciona como mentor: estoy desarrollando este proyecto para aprender a construir un producto profesional desde cero y para publicarlo en mi GitHub como proyecto de portafolio en ciberseguridad.

### Marco de trabajo

Sigue `docs/ENGINEERING_MANUAL.md` y `CLAUDE.md`. El proyecto completo es **Nivel 3**, por lo que aplican `IMPLEMENTATION_PLAN.md`, `PROGRESS.md`, `DECISIONS.md`, conformidad antes de implementar cada fase y auditoría final. Las tareas individuales dentro de una fase pueden ser de Nivel 1 o 2; decláralo en cada una.

Reglas de ritmo:

- Trabaja **una fase a la vez**. Al terminar una fase, detente, entrega el cierre (formato al final) y espera mi aprobación antes de abrir la siguiente.
- Dentro de cada fase, trabaja **una tarea T-XX a la vez** con su ciclo completo: cambio mínimo, validación, revisión del diff, corrección y registro.
- Al cerrar cada tarea, explícame en pocas líneas qué creaste, por qué esa decisión y cómo puedo ejecutarlo y probarlo yo mismo.
- Tú creas y editas los archivos en el repositorio; no me pegues el código completo en el chat salvo que te lo pida.

### Producto

NetSentinel es una plataforma de monitoreo, análisis y detección de amenazas en redes, inspirada en Wireshark, pero orientada a convertir datos técnicos en información visual y comprensible. Debe responder:

- Qué dispositivos están conectados y qué IP se comunican.
- Qué conexiones entran y salen, y con qué protocolos (TCP, UDP, DNS, HTTP, HTTPS/TLS, ICMP, ARP y otros).
- Qué servicios generan más tráfico y cuántos MB/GB/TB consume cada dispositivo.
- Qué tráfico es local y cuál sale realmente a Internet.
- Qué conexiones son sospechosas y qué eventos podrían ser amenazas, con su evidencia.

Módulos funcionales:

- **Captura:** detección de interfaces, selección de interfaz, captura en tiempo real, filtros BPF configurables, dirección entrante/saliente, tamaños y velocidades.
- **Consumo:** subida y bajada totales; por dispositivo, IP, protocolo y servicio; por hora, día, semana y mes; ranking de dispositivos; históricos; picos de tráfico.
- **Detección:** escaneo de puertos, conexiones repetitivas (beaconing), volúmenes anómalos, DNS sospechoso, coincidencia con indicadores de amenaza conocidos, dispositivos nuevos o con comportamiento anómalo, destinos inesperados.
- **Clasificación:** Normal / Sospechoso / Malicioso confirmado, basada en evidencias, reglas y nivel de confianza. Nunca se clasifica como maliciosa una conexión solo por su IP o puerto.
- **Alertas:** cada alerta explica qué ocurrió, cuándo, qué dispositivo e IP participaron, qué comportamiento la disparó, por qué es sospechosa y su nivel de confianza.
- **Inteligencia:** explicaciones en lenguaje natural ("El dispositivo 192.168.1.20 ha generado un volumen de tráfico superior a su comportamiento habitual"), resúmenes, tendencias, comparativas, informes diarios y anomalías estadísticas.
- **Historial:** registros de conexiones, estadísticas, alertas y dispositivos; consultas históricas; exportación CSV, JSON y PDF; almacenamiento optimizado (metadatos, no paquetes).
- **Dashboard:** interfaz web oscura estilo SOC, responsive, con secciones Dashboard, Network Monitor, Traffic Analytics, Connected Devices, Threat Detection, Security Alerts, Connection History, Reports y Settings. El Dashboard principal muestra tráfico entrante y saliente total, velocidades actuales, conexiones activas, dispositivos, alertas, gráfico en tiempo real, ranking por consumo y distribución por protocolo.

Stack propuesto (confírmalo o propón cambios justificados en `DECISIONS.md`): Python, FastAPI, Zeek, Scapy, PyShark/TShark; React, TypeScript, Tailwind CSS, Recharts o Chart.js; PostgreSQL; Redis; Docker y Docker Compose.

### Limitaciones técnicas que debes analizar en la Fase 1

No las des por resueltas: confírmalas o corrígelas, y documenta cada decisión como D-XX.

1. **Docker y captura:** en Windows y macOS, Docker Desktop corre en una máquina virtual y un contenedor no ve el tráfico real del equipo; `network_mode: host` solo sirve en Linux. Evalúa ejecutar el agente de captura de forma nativa en el host y dejar en Docker la API, PostgreSQL, Redis y el frontend.
2. **Zeek y el sistema operativo:** Zeek no corre de forma nativa en Windows, y WSL2 tampoco ve el tráfico del host Windows. Define el motor de captura por plataforma (por ejemplo, Scapy/libpcap o Npcap en vivo, Zeek en Linux o para análisis de archivos pcap).
3. **Visibilidad en redes conmutadas:** un equipo normal solo ve su propio tráfico y el broadcast/multicast. El consumo por dispositivo de toda la red requiere puerto espejo (SPAN), un router compatible (NetFlow/sFlow/IPFIX) o agentes autorizados. La interfaz debe indicar qué alcance de visibilidad tiene cada fuente de captura, para no mostrar cifras incompletas como si fueran totales.
4. **Tráfico cifrado:** solo metadatos y patrones (DNS, SNI, JA3/JA4 si aplica, tamaños, tiempos).
5. **Privilegios:** la captura requiere permisos elevados. Propón separación de privilegios (por ejemplo, `cap_net_raw`/`cap_net_admin` en Linux, Npcap en Windows) en lugar de ejecutar todo el backend como administrador.
6. **Recursos:** define con números el objetivo de "bajo consumo" (CPU y RAM del agente a cierta tasa de paquetes por segundo) y cómo se medirá.
7. **Pruebas reproducibles:** la validación no puede depender de tráfico en vivo. Propón un conjunto de archivos pcap en `tests/fixtures/` (generados en laboratorio propio o de fuentes públicas con licencia compatible) con resultados esperados conocidos.
8. **IA y privacidad:** cualquier uso de un LLM externo debe ser opcional, desactivado por defecto y enviar solo datos agregados o anonimizados.

### Arquitectura de referencia

Parte de esta estructura y ajústala si lo justificas con una decisión D-XX:

```
NetSentinel/
├── backend/
│   └── app/
│       ├── api/          # FastAPI: REST + WebSocket
│       ├── core/         # configuración, logging, seguridad
│       ├── capture/      # agente de captura (proceso independiente con privilegios)
│       ├── analyzers/    # normalización de paquetes a eventos y flujos
│       ├── detection/    # reglas, puntuación de confianza, alertas
│       ├── analytics/    # agregaciones y estadísticas de consumo
│       ├── database/     # sesión, migraciones
│       ├── models/       # modelos ORM y esquemas
│       └── services/     # lógica de aplicación, informes, inteligencia
├── frontend/src/{components,pages,charts,services,hooks}
├── config/  logs/  reports/  tests/  docs/
├── docker-compose.yml
└── README.md
```

Flujo esperado de datos: agente de captura → eventos normalizados → bus de eventos (Redis Streams u otra opción justificada) → agregación, estadísticas y detección → PostgreSQL → API REST/WebSocket → dashboard.

### Plan de fases

He reordenado ligeramente las fases originales: la persistencia básica llega antes porque las estadísticas y la detección la necesitan, y la API se construye antes que el dashboard para que el frontend consuma datos reales desde el inicio. Si ves un orden mejor, propónlo.

| Fase | Contenido | Criterios de aceptación mínimos (sí/no) |
|---|---|---|
| 1 | Arquitectura y entorno | Plan y decisiones aprobados; `docker compose up` levanta PostgreSQL y Redis en estado healthy; `GET /api/v1/health` devuelve 200; el frontend compila; pytest, ruff, mypy, ESLint y `tsc --noEmit` se ejecutan sin errores; `CLAUDE.md` tiene los comandos reales |
| 2 | Motor de captura | Lista las interfaces; captura en la interfaz elegida y emite eventos con IP, puertos, protocolo, tamaño y dirección; procesa un pcap de `tests/fixtures/` con conteos esperados exactos; sin permisos muestra un mensaje claro; si la interfaz desaparece, registra el error y no tumba el resto del sistema |
| 3 | Normalización, flujos y persistencia base | Esquema de evento versionado; agregación de paquetes en flujos; clasificación local/Internet (RFC 1918, link-local, multicast, IPv6 ULA); inventario de dispositivos (IP, MAC, fabricante OUI, nombre cuando sea visible); migraciones aplicables desde cero |
| 4 | Estadísticas de consumo | Totales por dispositivo, IP, protocolo y servicio que coinciden con un cálculo independiente (por ejemplo, tshark) sobre el mismo pcap; series por hora, día, semana y mes; ranking; detección de picos |
| 5 | Motor de detección | Una regla por cada comportamiento listado, cada una con al menos una prueba que dispara la alerta y otra con tráfico normal que no la dispara; cada alerta contiene todos los campos exigidos; "Malicioso confirmado" exige evidencia corroborada (por ejemplo, IOC de alta confianza más comportamiento), documentada en `DECISIONS.md` |
| 6 | API y tiempo real | Endpoints REST documentados en OpenAPI; WebSocket con métricas en vivo; autenticación activa; escucha en 127.0.0.1 por defecto; pruebas de integración de los endpoints |
| 7 | Dashboard | Las 9 secciones con datos reales de la API; tema oscuro SOC; responsive; estados de carga, vacío y error en cada vista |
| 8 | Historial, retención y exportación | Retención configurable y resúmenes (rollups) para datos antiguos; consultas paginadas con filtros; exportación CSV, JSON y PDF verificada con archivos reales |
| 9 | Inteligencia e informes | Líneas base por dispositivo y detección de anomalías estadísticas; explicaciones generadas a partir de la evidencia de cada alerta; informe diario; LLM opcional y desactivado por defecto |
| 10 | Pruebas, optimización y documentación | Suite completa en verde con resultados reales; objetivo de recursos medido y reportado; revisión de seguridad y de rendimiento; README, LICENSE, SECURITY.md, CONTRIBUTING.md y CI en GitHub Actions; auditoría final independiente del diff |

Cada fase se descompone en `IMPLEMENTATION_PLAN.md` con tareas que siguen esta plantilla:

```
### T-XX: <nombre de la tarea>
- Objetivo:
- Alcance (incluye / excluye):
- Archivos:
- Resultado esperado:
- Validación (comando o comprobación):
- Criterio de terminado:
- Estado: pendiente | en curso | implementado | validado
```

### Lo que debes hacer ahora

**Fase 1, paso 1: análisis (sin escribir código).**

1. Inspecciona el repositorio (estará casi vacío) y lee `CLAUDE.md` y `docs/ENGINEERING_MANUAL.md`.
2. Analiza los requisitos y las 8 limitaciones técnicas anteriores.
3. Hazme las preguntas críticas, de forma concreta y con opciones. Como mínimo:
   - Sistema operativo del equipo donde correrá el agente (Windows, Linux, macOS) y si dispongo de una VM Linux para laboratorio.
   - Alcance de captura inicial: solo este equipo, puerto espejo SPAN o exportación de flujos desde un router.
   - Herramientas ya instaladas y sus versiones (Python, Node, Docker, Npcap/libpcap, Zeek, tshark).
   - Objetivo numérico de consumo de recursos que propones para que yo lo acepte o lo ajuste.
4. Escribe las suposiciones no críticas que adoptes, con su motivo.

**Fase 1, paso 2: plan (después de mis respuestas).**

5. Propón la arquitectura definitiva con su diagrama de componentes y flujo de datos.
6. Crea `IMPLEMENTATION_PLAN.md` (todas las fases a alto nivel y la Fase 1 en detalle con tareas T-XX), `DECISIONS.md` (una entrada D-XX por cada decisión: motor de captura por plataforma, qué corre en Docker y qué en el host, bus de eventos, base de datos y retención, autenticación, uso de IA) y `PROGRESS.md`.
7. Detente y espera mi conformidad.

**Fase 1, paso 3: implementación (después de mi conformidad).**

8. Crea el esqueleto del proyecto, la configuración de dependencias, linters y formateadores, `docker-compose.yml`, `.env.example` sin secretos, `.gitignore`, el endpoint de salud y una prueba mínima por componente.
9. Rellena los comandos reales en `CLAUDE.md`.
10. Valida todos los criterios de la Fase 1 con los comandos del proyecto y entrega el cierre.

### Formato de cierre de cada fase

```
Resultado: <una frase>.
- Tareas: T-XX <estado> … (implementado / validado / parcialmente validado / pendiente)
- Archivos creados, modificados o eliminados:
- Decisiones y suposiciones (D-XX):
- Pruebas: <comando> -> <resultado real: ejecutadas, superadas, fallidas, omitidas>
- Linter y tipos: <comando> -> <resultado real>
- Errores encontrados y cómo se resolvieron:
- Limitaciones conocidas:
- Pendientes:
- Cómo lo pruebo yo: <pasos concretos para reproducir la validación>
```

Si alguna verificación no pudo ejecutarse, escríbela como "no ejecutada" con el motivo. No uses "debería funcionar" para nada que no se haya ejecutado.

---

## Parte C: Prompt para avanzar de fase

```
La Fase <N> queda aprobada. Antes de empezar la Fase <N+1>:
1. Actualiza PROGRESS.md con el estado real de la Fase <N>.
2. Revisa si algo de lo aprendido en la Fase <N> cambia el plan; si es así,
   actualiza IMPLEMENTATION_PLAN.md y dime qué cambió.
3. Detalla la Fase <N+1> en tareas T-XX con criterios sí/no.
4. Lista las preguntas críticas que tengas y las decisiones D-XX que vayas a tomar.
Detente y espera mi conformidad antes de implementar.
```

# Registro de decisiones (ADR ligero)

Formato: contexto → decisión → alternativas descartadas → consecuencias.
Estado: `propuesta` (pendiente de conformidad) | `aceptada` | `sustituida por D-XX`.

Entorno detectado el 2026-12-08: Windows 10 Pro 19045, Intel i5-4310U (2 núcleos / 4 hilos),
15,4 GB RAM, interfaz principal Wi-Fi (Intel AC 7260), Python 3.12.5, Node 26.13.1, npm 11.20,
git 2.46, WSL2 con Ubuntu 22.04.5 (systemd activo, ~3,8 GB RAM asignada), VirtualBox.
No instalados: Docker, Npcap, Wireshark/tshark, Zeek.

---

## D-01: Motor de captura por plataforma — aceptada
- **Contexto:** Zeek no corre en Windows; WSL2 y los contenedores no ven el tráfico del host Windows.
  El usuario eligió ejecutar el agente en Windows nativo.
- **Decisión:** agente en Python nativo en Windows usando **Scapy sobre Npcap** (`AsyncSniffer`,
  `store=False`, filtro BPF). El código de captura se esconde tras una interfaz `CaptureSource`
  con dos implementaciones: `LiveCaptureSource` (interfaz de red) y `PcapFileSource` (archivo pcap,
  usada por las pruebas). Linux/libpcap queda soportado por diseño (Scapy es multiplataforma),
  pero solo se valida en Windows.
- **Descartado:** Zeek como motor principal (no corre en Windows; se reconsiderará como analizador
  opcional de pcaps en Linux tras la Fase 10). PyShark/TShark en vivo (lanza un proceso externo,
  más memoria y latencia; tshark se usará como **oráculo de validación**, ver D-11).
- **Consecuencias:** hay que instalar Npcap antes de la Fase 2. Riesgo de rendimiento de Scapy
  (disección en Python); si no cumple D-10 se sustituye la disección por un parser ligero
  (dpkt) manteniendo la interfaz `CaptureSource`.
- **Actualización (Fase 10):** la medición confirmó el riesgo (61 % de CPU frente al 15 %).
  La captura en vivo ya no usa `AsyncSniffer`: lee tramas sin diseccionar y las interpreta un
  parser propio con `struct` en lugar de dpkt (ver D-20).

## D-02: Qué corre en Docker y qué en el host — aceptada
- **Decisión:**
  - **Docker (Docker Engine en WSL, D-03):** PostgreSQL y Redis desde la Fase 1. Imágenes de API,
    worker y frontend se añaden en la Fase 10 como perfil opcional de compose.
  - **Host Windows nativo:** agente de captura (siempre: necesita ver el tráfico real).
  - **Desarrollo (Fases 1–9):** API, worker y frontend se ejecutan nativos en Windows (venv y Vite),
    lo que simplifica depuración, pruebas y recarga en caliente.
- **Descartado:** `network_mode: host` (solo funciona en Linux); todo en contenedores (el agente
  no vería tráfico).
- **Consecuencias:** el agente y la API se conectan a `localhost:6379` / `localhost:5432`, que WSL2
  reenvía a Windows (localhostForwarding). Se verifica explícitamente en T-03.

- **Actualización (Fase 10):** el perfil de compose con imágenes de API y worker queda
  **aplazado** (ver D-26).

## D-03: Docker Engine dentro de WSL Ubuntu (sin Docker Desktop) — aceptada
- **Contexto:** elección del usuario. Ubuntu 22.04 en WSL2 ya tiene systemd activo.
- **Decisión:** instalar `docker-ce` + plugin `docker compose` desde el repositorio oficial de
  Docker en Ubuntu. Los comandos de infraestructura se ejecutan con `wsl -d Ubuntu-22.04 -- docker compose ...`
  desde la raíz del repo (montada como `/mnt/c/...`).
- **Consecuencias:** la instalación requiere `sudo` dentro de WSL: la hace el usuario con los
  comandos que se le darán en T-03. Los volúmenes de datos son volúmenes nombrados de Docker
  (viven en el disco de WSL, no en `/mnt/c`, para evitar lentitud y problemas de permisos).
  Aviso detectado: `C:\Users\gabri\.wslconfig` contiene la clave `network.generateResolvConf`,
  que no es válida ahí (pertenece a `/etc/wsl.conf`); WSL la ignora, no bloquea nada.

## D-04: Alcance de visibilidad — aceptada
- **Contexto:** en Wi-Fi/red conmutada el equipo solo ve su tráfico, broadcast y multicast.
  El usuario eligió "solo este equipo".
- **Decisión:** cada fuente de captura declara `visibility_scope` ∈ {`host_local`, `span`,
  `flow_export`, `pcap_file`}. Inicialmente solo se implementa `host_local` y `pcap_file`.
  El esquema de evento lleva la fuente; la API y el dashboard muestran el alcance en cada vista de
  consumo ("Consumo de este equipo; otros dispositivos solo visibles por broadcast/ARP/mDNS").
- **Consecuencias:** el inventario de dispositivos de la red será parcial y se marcará como tal.
  `span` y `flow_export` quedan como extensiones futuras sin cambiar el esquema.

## D-05: Separación de privilegios — aceptada
- **Decisión:** el agente de captura es un **proceso independiente y mínimo**: captura, extrae
  metadatos de cabeceras (nunca payload) y publica en Redis. Es el único que importa Scapy/Npcap.
  Npcap se instala con **"Restrict Npcap driver's access to Administrators only"** activado, y el
  agente se lanza elevado; API, worker y frontend se ejecutan como usuario normal.
- **Descartado:** Npcap sin restricción (cualquier proceso del usuario podría capturar);
  ejecutar todo el backend como administrador.
- **Consecuencias:** sin elevación, el agente detecta el error de acceso y muestra un mensaje
  claro (criterio de la Fase 2). En Linux el equivalente sería `setcap cap_net_raw,cap_net_admin=eip`
  sobre el intérprete del venv del agente (documentado, no validado).

## D-06: Bus de eventos — aceptada
- **Decisión:** **Redis Streams**. El agente publica eventos de paquete en lotes (pipeline cada
  ≤500 eventos o ≤1 s) en `ns:events:v1`, con `MAXLEN ~` acotado. El worker consume con un
  consumer group (ACK tras procesar), lo que permite reiniciarlo sin perder eventos recientes.
  Métricas en vivo para el WebSocket se publican en Redis Pub/Sub.
- **Descartado:** Kafka/NATS (excesivo para un solo host); cola en memoria (acopla agente y worker,
  y el agente privilegiado haría demasiado trabajo).
- **Consecuencias:** la agregación en flujos, estadísticas y detección corren en el **worker**
  sin privilegios, no en el agente.

## D-07: Base de datos, migraciones y retención — aceptada
- **Decisión:** PostgreSQL 16 (imagen oficial) + SQLAlchemy 2 (async) + asyncpg + Alembic.
  Se persisten flujos, dispositivos, estadísticas agregadas y alertas; nunca paquetes.
  Retención y rollups (minuto → hora → día) se diseñan en la Fase 8 con tablas de agregados
  propias y borrado por lotes; particionado por tiempo si las mediciones lo justifican.
- **Descartado:** TimescaleDB (añade dependencia; se reconsiderará si los rollups manuales no
  bastan); SQLite (concurrencia worker/API limitada).

## D-08: Autenticación de la API — aceptada (detalle en Fase 6)
- **Decisión:** usuario administrador local creado en el primer arranque (contraseña con argon2),
  login que emite un JWT de vida corta; el WebSocket se autentica con ese token. La API escucha en
  `127.0.0.1` por defecto; escuchar en otra interfaz exige configuración explícita.
- **Fase 1:** solo existe `/api/v1/health`, público y sin datos sensibles.

## D-09: Uso de IA — aceptada (detalle en Fase 9)
- **Decisión:** las explicaciones se generan por **plantillas deterministas** a partir de la
  evidencia de cada alerta. Un proveedor LLM externo es opcional, **desactivado por defecto**
  (`NS_LLM_ENABLED=false`), solo recibe agregados anonimizados (IPs sustituidas por
  identificadores, sin dominios salvo opción explícita) y nunca cambia la clasificación de una alerta.

## D-10: Objetivo de recursos del agente — aceptada por el usuario (opción estándar)
- **Objetivo:** a **2.000 paquetes/s sostenidos** durante 60 s: CPU media del proceso del agente
  **≤ 15 % de un núcleo**, RSS **≤ 150 MB**, pérdida de paquetes **≤ 1 %**.
- **Medición (Fase 10, preparada en Fase 2):** reproducir un pcap a tasa fija contra el agente
  y muestrear el proceso con `psutil` cada segundo; la pérdida se calcula como paquetes enviados
  frente a eventos publicados (y estadísticas de Npcap cuando estén disponibles). Resultado en
  `docs/PERFORMANCE.md`.

## D-11: Pruebas reproducibles con pcaps — aceptada
- **Decisión:** los pcaps de `tests/fixtures/` se **generan con un script determinista de Scapy**
  (`tests/fixtures/generate.py`, semilla fija, IPs de documentación RFC 5737/3849 y RFC 1918),
  cada uno acompañado de un `*.expected.json` con los conteos exactos. Así no hay problemas de
  licencia ni de privacidad. Para estadísticas (Fase 4) se usará **tshark** como oráculo
  independiente sobre los mismos pcaps (requiere instalar Wireshark).
- **Consecuencias:** ninguna prueba automática depende de tráfico en vivo ni de privilegios.

## D-12: Stack de frontend — aceptada
- **Decisión:** Vite + React 19 + TypeScript (strict) + Tailwind CSS v4 + Recharts; ESLint
  (flat config) y `tsc --noEmit`; Vitest + Testing Library para pruebas.
- **Descartado:** Chart.js (Recharts encaja mejor con componentes React declarativos).

## D-13: Herramientas de Python — aceptada
- **Decisión:** Python 3.12, `venv` + `pip` con `pyproject.toml` (dependencias de desarrollo como
  extra `[dev]`), FastAPI + Uvicorn, pydantic-settings para configuración por variables `NS_*`,
  ruff (lint + formato), mypy `strict`, pytest (+ pytest-asyncio, httpx).
- **Descartado:** Poetry/uv (otra herramienta que instalar; se puede migrar sin cambiar código).

## D-14: Estructura del repositorio — aceptada
- **Ajuste sobre la referencia:** se añade `backend/app/worker/` (punto de entrada del proceso
  que consume el bus y ejecuta analyzers, analytics, detection y persistencia) y
  `backend/app/capture/__main__.py` como punto de entrada del agente. Las pruebas de Python viven
  en `backend/tests/` (junto a su `pyproject.toml`), las del frontend en `frontend/src/**`, y los
  pcaps compartidos en `tests/fixtures/` en la raíz.
- **Motivo:** tres procesos con responsabilidades y privilegios distintos (agente, worker, API)
  comparten código de modelos y configuración dentro de un mismo paquete `app`.

## D-15: oxlint en lugar de ESLint en el frontend — aceptada provisionalmente (P-06: sin respuesta del usuario; sigue vigente)
- **Contexto:** la plantilla actual de Vite (create-vite 9.4) instala **TypeScript 7** (compilador
  nativo en Go) y **oxlint**. TypeScript 7 no expone la API de JavaScript del compilador en la que
  se apoya `typescript-eslint`, por lo que ESLint con reglas de tipos no es viable sin bajar a TS 5/6.
- **Decisión:** usar **oxlint 1.x** (`npm run lint` → `oxlint --deny-warnings`) con los plugins
  react, typescript, oxc, import y vitest; categoría `correctness` como error y `suspicious` como
  aviso (los avisos también fallan). La comprobación de tipos sigue siendo `tsc -b` (equivale a
  `tsc --noEmit`: ambos tsconfig tienen `noEmit: true`).
- **Descartado:** bajar a TypeScript 5.x para usar ESLint + typescript-eslint (pierde el compilador
  nuevo, más rápido, y va contra la plantilla oficial).
- **Consecuencias:** el criterio de la Fase 1 "ESLint sin errores" se cumple con oxlint. Si el
  usuario prefiere ESLint, se sustituye con una tarea de Nivel 2 bajando TypeScript.
- Ajustes sobre la plantilla: `"strict": true` explícito en ambos tsconfig; desactivada
  `react/react-in-jsx-scope` (obsoleta con el runtime JSX automático); `no-unassigned-import`
  permite solo imports de CSS y de `@testing-library/jest-dom/vitest`.

---

Decisiones tomadas durante la implementación (Fases 2–10). Se aplicaron con el mandato del
usuario de completar todas las fases; se pueden revisar.

## D-16: SQLite para las pruebas y como modo sin Docker — aceptada
- **Decisión:** el mismo esquema y las mismas migraciones funcionan sobre SQLite (aiosqlite) y
  PostgreSQL. Las pruebas usan un SQLite temporal migrado desde cero; `NS_DATABASE_URL` permite
  usarlo también fuera de las pruebas. Una prueba marcada `integration` migra un PostgreSQL real.
- **Consecuencias:** fechas siempre con zona (`UtcDateTime` marca como UTC lo que SQLite devuelve
  sin zona). Las consultas evitan funciones específicas de un motor.

## D-17: Puerto 5433 y proceso que mantiene WSL encendido — aceptada
- **Decisión:** PostgreSQL se publica en `127.0.0.1:5433` para no chocar con un PostgreSQL nativo
  de Windows. `scripts/infra.ps1 up` deja un `sleep infinity` oculto en WSL porque WSL apaga la
  distribución (y Docker con ella) cuando ningún proceso de Windows la usa.

## D-18: "Malicioso confirmado" por correlación — aceptada
- **Decisión:** ninguna regla aislada clasifica como maliciosa. El motor emite la alerta
  `confirmed_threat` solo si un IOC de confianza ≥ 0,9 queda corroborado por una alerta de
  comportamiento (beaconing, DNS sospechoso, destino inesperado…) del mismo equipo **hacia el mismo
  indicador** (la IP del IOC o un dominio con el mismo dominio base) en la ventana de correlación.
  El resto de reglas clasifica como "Sospechoso" con una confianza calculada desde la evidencia.

## D-19: Estadísticas en tres granularidades — aceptada
- **Decisión:** tabla de agregados con granularidad minuto y hora (cortes en UTC) y día (corte en
  `NS_TIMEZONE`). Las series de semana y mes se calculan desde los días. Retención por
  granularidad (7 / 90 / 730 días por defecto, editable) con borrado por lotes; minutos ≤ horas ≤
  días se valida al guardar.
- **Consecuencias:** cambiar `NS_TIMEZONE` no reescribe los días ya guardados.

## D-20: Parser ligero de tramas en la captura en vivo — aceptada (Fase 10)
- **Contexto:** con Scapy diseccionando cada paquete el agente usaba 61 % de un núcleo a 2.000 pps.
- **Decisión:** `LiveCaptureSource` lee con `conf.L2listen(...).recv_raw()` (bytes, sin disección)
  en un hilo propio; `app/capture/fastparse.py` extrae los metadatos con `struct` en los casos
  comunes y delega en el parser de Scapy cualquier caso raro. `PcapFileSource` sigue usando Scapy.
- **Descartado:** dpkt (otra dependencia, y habría que replicar igualmente la semántica de Scapy).
- **Consecuencias:** 9 % de CPU medido (docs/PERFORMANCE.md). La equivalencia con Scapy es
  obligatoria y la comprueba `tests/test_fastparse.py`. La ruta en vivo con Npcap real queda
  pendiente de validar (P-03).

## D-21: Regla de escaneo de puertos incremental — aceptada (Fase 10)
- **Decisión:** contadores por destino y por puerto que suman al entrar un sondeo en la ventana y
  restan al salir; la evidencia completa solo se calcula al emitir. Misma semántica que antes.
- **Motivo:** recalcular la ventana en cada paquete era O(ventana) y saturaba el worker durante un
  escaneo (~420 eventos/s); ahora supera los 25.000 eventos/s.

## D-22: Endurecimiento de la autenticación — aceptada
- **Decisión:** (1) el WebSocket recibe el token como subprotocolo (`["bearer", token]`), no en la
  URL; (2) el servidor bloquea la API (403) y el WebSocket (1008) hasta cambiar la contraseña
  inicial; (3) la API rechaza cabeceras `Host` fuera de `NS_ALLOWED_HOSTS` (DNS rebinding);
  (4) 5 intentos fallidos de login por IP en 5 minutos → 429; (5) cambiar la contraseña
  invalida los tokens anteriores: `users.token_version` (migración 0005) viaja en el claim `ver`
  del JWT y se incrementa con cada cambio; `/auth/change-password` devuelve un token nuevo.

## D-23: Proveedores de IA y anonimización — aceptada (detalla D-09)
- **Decisión:** proveedores Anthropic (`claude-opus-5-5` por defecto) y Google Gemini
  (`gemini-3.8-flash`), elegibles con `NS_LLM_PROVIDER`, como extra opcional `[llm]`. Solo se envían
  claves de una lista blanca de agregados; IPv4, IPv6 y MAC se eliminan también de claves y
  valores; dominios solo con `NS_LLM_INCLUDE_DOMAINS=true`. Uso exclusivo en el resumen del informe
  diario; ante error, rechazo o tiempo agotado (120 s) se usa la plantilla.
- **Validación:** una llamada real a Gemini con datos de los fixtures (2026-12-11, 57 s).

## D-24: Líneas base por dispositivo con EWMA — aceptada
- **Decisión:** media y varianza exponenciales (α = 0,1) de los bytes por hora de cada dispositivo;
  alerta `baseline_anomaly` (sospechoso) si z ≥ 4, con al menos 24 horas aprendidas y 10 MB en la
  hora. Se actualiza cada 10 minutos desde las estadísticas horarias.

## D-25: Zona horaria explícita en la persistencia — aceptada (Fase 10)
- **Contexto:** `persist()` leía la zona de la configuración global (`.env`), no la del proceso; una
  prueba pasaba solo porque el `.env` del desarrollador tenía `America/Bogota`. Se detectó al
  ejecutar la suite en Linux limpio (emulación del CI).
- **Decisión:** la zona viaja como parámetro (`persist(..., tz)`, `import_pcap(..., tz)`), tomada de
  la configuración del worker. La suite pasa con cualquier `NS_TIMEZONE`.

## D-26: CI en GitHub Actions — aceptada (Fase 10)
- **Decisión:** `.github/workflows/ci.yml` ejecuta en Ubuntu lo mismo que `CLAUDE.md`: ruff, mypy,
  pytest (con PostgreSQL de servicio y tshark, así corren la integración y el oráculo),
  `pip-audit`; oxlint, `tsc`, Vitest, build y `npm audit`.
- Se ejecuta en cada push a cualquier rama y en cada pull request. Desde D-27 también construye la
  imagen opcional.

## D-28: Captura robusta ante tráfico real — aceptada (Fase 10)
- **Contexto:** la primera prueba con tráfico real (Linux/WSL2, descarga de 1 GB) mostró que el
  kernel descartaba el 10,8 % de las tramas sin que el agente lo supiera, y el 17-25 % al arrancar
  cada descarga, por el buffer de 64 KB de Scapy y por el convoy del GIL entre lector y consumidor.
- **Decisión:** (1) buffer del socket de 8 MB (`SO_RCVBUF`; aviso si `net.core.rmem_max` lo
  recorta); (2) descartes del kernel (`PACKET_STATISTICS`) o del driver (`pcap_stats`) leídos cada
  segundo y sumados a `dropped`, con aviso en el log como mucho una vez por minuto; (3)
  `sys.setswitchinterval(0.0005)` solo en el proceso del agente en vivo; (4) cola limitada
  también a 32 MB.
- **Descartado:** dar al agente `CAP_NET_ADMIN` para forzar un buffer mayor (`SO_RCVBUFFORCE`):
  más privilegio del necesario. Un lector en un proceso aparte o con anillo `PACKET_MMAP`
  eliminaría el convoy del todo, a costa de mucha más complejidad: solo si hiciera falta.
- **Consecuencias:** a la tasa de diseño, 0 pérdidas con tráfico real; por encima, la pérdida se
  ve en el Monitor y en el log. Cifras en docs/PERFORMANCE.md.

## D-27: La API sirve la web; imagen Docker opcional de API y worker — aceptada (Fase 10)
- **Decisión:** (1) si existe `frontend/dist` (`NS_FRONTEND_DIR`), la API sirve la web en su misma
  dirección, con cualquier ruta desconocida → `index.html`, `assets/` con caché inmutable y una
  CSP estricta (ver SECURITY.md); en desarrollo sigue el proxy de Vite. (2) `Dockerfile` multietapa
  (Node compila la web; Python 3.12 slim, usuario sin privilegios uid 10001) y perfil `app` en
  `docker-compose.yml`: `migrate` (una vez), `api` (publicada solo en `127.0.0.1`) y `worker`,
  con volúmenes para `config/` y `reports/`. Sin `--profile app` nada cambia: `infra.ps1 up`
  sigue levantando solo PostgreSQL y Redis.
- **El agente sigue nativo** (D-01): un contenedor no vería el tráfico real del equipo. Publica
  en Redis por `127.0.0.1` igual que antes.
- **Consecuencias:** dentro del contenedor la API escucha en `0.0.0.0` (necesario para publicar
  el puerto) y el log muestra el aviso de D-08; fuera solo es accesible por loopback. No ejecutar
  a la vez el worker nativo y el del contenedor: se repartirían los eventos.

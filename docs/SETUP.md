# Instalación y operación

Probado en Windows 10 Pro (19045) con WSL2 Ubuntu 22.04. En Linux funciona igual salvo donde se
indica (la CI ejecuta toda la suite en Ubuntu).

## 1. Requisitos
| Componente | Para qué | Notas |
|---|---|---|
| Python 3.12 | agente, worker, API | `python --version` |
| Node 24 o superior | dashboard | `node --version` |
| Docker Engine | PostgreSQL 16 y Redis 7 | En Windows, **dentro de WSL Ubuntu** (no hace falta Docker Desktop, D-03) |
| Npcap (Windows) | captura en vivo | Instalar con **"Restrict Npcap driver's access to Administrators only"** (D-05). En Linux basta libpcap. |
| Wireshark/tshark | opcional | Solo para la prueba que compara las estadísticas con tshark |

### Docker Engine en WSL Ubuntu (una vez)
```bash
sudo apt-get update && sudo apt-get install -y ca-certificates curl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
  | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo usermod -aG docker $USER
```
Después, en PowerShell: `wsl --shutdown` y comprueba con `wsl -d Ubuntu-22.04 -- docker run --rm hello-world`.

## 2. Configuración
```powershell
copy .env.example .env
```
Edita `.env` y cambia **todas** las contraseñas `change-me`. Variables principales (todas con
prefijo `NS_`; los valores por defecto son los seguros):

| Variable | Por defecto | Uso |
|---|---|---|
| `NS_POSTGRES_PASSWORD`, `NS_REDIS_PASSWORD` | — | Obligatorias |
| `NS_POSTGRES_PORT` | `5433` en `.env.example` | 5433 para no chocar con un PostgreSQL nativo (D-17) |
| `NS_API_HOST` / `NS_API_PORT` | `127.0.0.1` / `8000` | No cambies el host salvo que sepas lo que haces (SECURITY.md) |
| `NS_ALLOWED_HOSTS` | `["127.0.0.1","localhost"]` | Valores aceptados en la cabecera Host (JSON) |
| `NS_TIMEZONE` | `UTC` | Zona IANA (p. ej. `America/Bogota`) para cortar días, semanas y meses |
| `NS_CAPTURE_INTERFACE` | interfaz por defecto | Nombre de la interfaz de captura |
| `NS_CAPTURE_BPF` | vacío | Filtro BPF, p. ej. `not port 22` |
| `NS_CAPTURE_LOCAL_IPS` | `[]` | IPs extra que cuentan como "este equipo" (JSON) |
| `NS_ADMIN_USERNAME` / `NS_ADMIN_PASSWORD` | `admin` / generada | Contraseña inicial; vacía = se genera y se muestra una vez |
| `NS_JWT_SECRET` | generado en `config/jwt_secret` | ≥ 32 caracteres si lo defines |
| `NS_JWT_TTL_MINUTES` | `60` | Duración de la sesión |
| `NS_LLM_ENABLED` | `false` | Resumen opcional por IA del informe diario (ver §7) |

Retención e informe diario se ajustan desde **Configuración** en el dashboard (se guardan en la base
de datos): minutos 7 días, horas 90, días 730, conexiones 30, alertas cerradas 365, informes 365.

## 3. Infraestructura
```powershell
.\scripts\infra.ps1 up       # arranca PostgreSQL y Redis y espera a que estén "healthy"
.\scripts\infra.ps1 status   # estado y accesibilidad desde Windows
.\scripts\infra.ps1 down     # los detiene (los datos se conservan en volúmenes)
```
WSL apaga Ubuntu cuando ningún proceso de Windows lo usa; `up` deja un proceso oculto que lo
mantiene encendido y `down` lo termina. En Linux: `docker compose up -d --wait`.

## 4. Backend
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"     # o ".[llm]" para el proveedor de IA
.\.venv\Scripts\python.exe -m app.database migrate         # crea o actualiza el esquema
```
Abre una terminal por proceso (todas desde `backend/`):

| Proceso | Comando | Privilegios |
|---|---|---|
| API | `.\.venv\Scripts\python.exe -m app.api` | usuario normal |
| Worker | `.\.venv\Scripts\python.exe -m app.worker` | usuario normal |
| Agente | `.\.venv\Scripts\python.exe -m app.capture --interface "Wi-Fi"` | **administrador** (Windows) |

- La primera vez, la API crea el usuario `admin` y **muestra su contraseña inicial una sola vez**
  en el log. Al entrar en el dashboard tendrás que cambiarla (la API está bloqueada hasta entonces).
- `python -m app.capture --list-interfaces` lista las interfaces (la marcada con `*` es la de por
  defecto). Si falta Npcap o permisos, el agente lo explica y termina con código 2; si la interfaz
  desaparece, lo registra y reintenta sin caerse.
- En Linux, en lugar de ejecutar como root concede capacidades solo al intérprete del venv:
  `sudo setcap cap_net_raw,cap_net_admin=eip "$(readlink -f .venv/bin/python)"`.

### Analizar capturas sin Npcap
```powershell
.\.venv\Scripts\python.exe -m app.worker --pcap C:\ruta\captura.pcapng --local-ip 192.168.1.10
```
Importa el archivo completo (flujos, estadísticas, dispositivos y alertas) y termina. También
puedes pasar un pcap al agente (`--pcap`) para reproducirlo por el bus como si fuera en vivo.

## 5. Dashboard
```powershell
cd frontend
npm install
npm run dev        # http://127.0.0.1:5173 (reenvía /api y /ws a la API)
```
**Sin Vite (uso diario):** `npm run build` una vez; la API sirve la web compilada en
`http://127.0.0.1:8000` (con CSP estricta, D-27). Vuelve a compilar tras actualizar el código.

Secciones: Dashboard, Monitor en vivo, Analítica de tráfico, Dispositivos, Detección, Alertas,
Historial de conexiones, Informes y Configuración. La documentación interactiva de la API está en
`http://127.0.0.1:8000/api/docs`.

### API y worker en Docker (opcional, D-27)
Si prefieres no ejecutarlos nativos, desde la raíz:
```powershell
wsl -d Ubuntu-22.04 -- docker compose --profile app up -d --build
```
Aplica las migraciones, arranca la API con la web en `http://127.0.0.1:8000` y el worker. Usan el
mismo `.env`; la contraseña inicial del admin aparece en `docker compose logs api` si la base es
nueva. El agente de captura sigue **nativo** (necesita ver el tráfico real). No ejecutes a la vez
el worker nativo y el del contenedor. Para pararlos: `docker compose --profile app down` (sin
`-v`: los volúmenes guardan configuración e informes).

## 6. Enriquecimiento opcional
- **Indicadores de amenaza (IOC):** copia `config/iocs.example.json` a `config/iocs.json` y añade
  entradas `{"type": "ip"|"cidr"|"domain", "value", "confidence" (0-1), "source", "description"}`.
  Una coincidencia con confianza ≥ 0,9, corroborada por un comportamiento sospechoso del mismo
  equipo hacia ese mismo indicador, produce "Malicioso confirmado" (D-18). Reinicia el worker tras cambiarlo.
- **Fabricantes (OUI):** `.\.venv\Scripts\python.exe -m app.analyzers.oui --download` descarga el
  registro del IEEE a `config/oui.csv` (sin él se usa una tabla mínima integrada).

## 7. Resumen por IA (opcional, desactivado)
Solo afecta al texto del informe diario; las alertas no lo usan nunca. Para activarlo:
1. `pip install -e ".[llm]"` en el venv.
2. En `.env`: `NS_LLM_ENABLED=true`, `NS_LLM_PROVIDER=anthropic` o `gemini`, `NS_LLM_API_KEY=...`
   (opcional `NS_LLM_MODEL`; por defecto `claude-opus-5-5` o `gemini-3.8-flash`).
3. Reinicia worker y API.

Se envían solo agregados del día (totales, protocolos, recuentos de alertas) con IP y MAC
eliminadas; los dominios solo si además pones `NS_LLM_INCLUDE_DOMAINS=true`. Si la llamada falla,
el informe usa el resumen por plantilla.

## 8. Mantenimiento
- El worker aplica la retención cada hora, actualiza las líneas base cada 10 minutos y genera el
  informe diario del día anterior a la hora configurada (`reports/daily/AAAA-MM-DD.{json,pdf}`).
- Copia de seguridad: `wsl -d Ubuntu-22.04 -- docker compose exec -T postgres pg_dump -U netsentinel netsentinel > backup.sql`.
- Medición de rendimiento: ver [PERFORMANCE.md](PERFORMANCE.md).

## 9. Problemas frecuentes
| Síntoma | Causa y solución |
|---|---|
| `docker compose` no encuentra `.env` | Ejecuta `infra.ps1` desde la raíz del repositorio |
| La API no conecta a PostgreSQL tras reiniciar Windows | WSL estaba apagado: `.\scripts\infra.ps1 up` |
| "Npcap no está instalado…" | Instala Npcap (§1) o usa `--pcap` |
| "Permisos insuficientes para capturar" | Abre la terminal del agente como administrador |
| HTTP 400 "Invalid host header" | Accedes con un nombre que no está en `NS_ALLOWED_HOSTS` |
| HTTP 403 en todo tras el primer login | Falta cambiar la contraseña inicial |
| HTTP 429 al iniciar sesión | 5 intentos fallidos: espera 5 minutos |
| El monitor en vivo dice "desconectado" | El worker no está corriendo, o Redis está parado |
| Días desplazados en las gráficas | `NS_TIMEZONE` no es tu zona; los días ya guardados conservan el corte con el que se guardaron |

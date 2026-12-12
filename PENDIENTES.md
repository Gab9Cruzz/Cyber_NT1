# Pendientes del usuario

Acciones que no puede hacer Claude (requieren tu cuenta, `sudo`, instaladores con privilegios
o material tuyo). Claude añade aquí cada nuevo pendiente en cuanto aparece y lo marca como
hecho cuando lo verifica.

Leyenda: `[ ]` pendiente · `[x]` hecho y verificado · **Bloquea:** qué tarea no puede cerrarse sin él.

---

## Abiertos

### P-01: Copiar el manual de ingeniería
- [ ] Copiar tu "Manual de ingeniería para Claude Opus" a `docs/ENGINEERING_MANUAL.md`.
- **Bloquea:** nada de forma estricta (mientras tanto se aplica el resumen de `CLAUDE.md`).
- Añadido: 2026-12-08

### P-03: Instalar Npcap
(La captura con tráfico real ya está validada en Linux/WSL2, D-28; esto valida Windows.)
- [ ] Descargar desde https://npcap.com e instalar marcando
  **"Restrict Npcap driver's access to Administrators only"** (D-05).
  Recomendado también: "Install Npcap in WinPcap API-compatible Mode".
- [ ] Después, validar la captura real: en una terminal de administrador,
  `.\.venv\Scripts\python.exe -m app.capture --list-interfaces` y luego
  `.\.venv\Scripts\python.exe -m app.capture --interface "Wi-Fi"` con API y worker en marcha;
  el Monitor en vivo debe mostrar tráfico.
- **Bloquea:** validar la captura en vivo (Fase 2) y la ruta `recv_raw` del parser ligero (D-20).
  Todo lo demás funciona sin Npcap (pcaps).
- Añadido: 2026-12-08

### P-06: Revisar la decisión D-15 (oxlint en lugar de ESLint)
- [ ] La plantilla actual de Vite usa TypeScript 7, incompatible con `typescript-eslint`.
  Se ha usado oxlint. Confirma si te vale o si prefieres ESLint bajando a TypeScript 5.x (ver `DECISIONS.md`).
- **Bloquea:** nada (el linter funciona); solo afecta al criterio literal "ESLint" de la Fase 1.
- Añadido: 2026-12-08

### P-07: Rotar la clave de la API de Gemini
- [ ] La clave se pegó en el chat el 2026-12-11. Revócala en Google AI Studio y crea una nueva;
  si quieres usar la IA, ponla solo en `.env` (`NS_LLM_API_KEY`, nunca en git).
- **Bloquea:** nada (la IA está desactivada: `NS_LLM_ENABLED=false`).
- Añadido: 2026-12-11

### P-08: Primer inicio de sesión y revisión visual del dashboard
- [ ] Arrancar API, worker y `npm run dev`, entrar con `admin` y la contraseña inicial, y cambiarla.
- [x] Recorrido automático (2026-12-11): Chromium headless con las nueve secciones en escritorio
  (1440×900) y móvil (390×844) contra la API real con datos de los fixtures. Sin errores de
  consola ni violaciones de CSP; se corrigió un desbordamiento horizontal del Dashboard en móvil.
- [ ] Tu revisión: el diseño y la usabilidad los decides tú (mejoras de interfaz previstas).
- **Bloquea:** nada funcional; la valoración del diseño queda para la fase de mejoras de la web.
- Añadido: 2026-12-11

### P-09: Activar la protección de la rama y revisar el primer CI
- [x] Primer CI en GitHub en verde (rama `fases-2-a-10`, commit 401d086, 2026-12-11).
- [ ] Opcional: Settings → Branches → exigir que `CI` pase antes de fusionar en `main`, y
  Settings → Security → activar "Private vulnerability reporting" (lo usa SECURITY.md).
- **Bloquea:** nada.
- Añadido: 2026-12-11

---

## Hechos

### P-04 (opcional): Instalar Wireshark (incluye tshark)
- [x] Instalar desde https://www.wireshark.org (si pregunta por Npcap, mantener el ya instalado).
- **Ya no bloquea:** la comparación con tshark se ejecuta en el CI (Linux) y se validó con
  tshark 4.4.19 en un contenedor. Instalarlo en Windows solo sirve para ejecutar esa prueba en local.
- Añadido: 2026-12-08
- Hecho: 2026-12-11 (Wireshark 4.6.10 con winget; las 5 pruebas del oráculo tshark pasan en Windows).

### P-05 (opcional): Corregir `.wslconfig`
- [x] En `C:\Users\gabri\.wslconfig`, la clave `network.generateResolvConf` (línea 5) no es
  válida en ese archivo; pertenece a `/etc/wsl.conf` dentro de Ubuntu. Elimínala o muévela.
- **Bloquea:** nada (solo genera un aviso).
- Añadido: 2026-12-08
- Hecho: 2026-12-11 (se quitó la sección `[network]`; copia en `.wslconfig.bak`; WSL arranca sin aviso).

### P-02: Instalar Docker Engine en WSL Ubuntu 22.04
- [x] Instalado por el usuario y verificado: `.\scripts\infra.ps1 up` deja PostgreSQL y Redis
  `healthy` y accesibles desde Windows (verificado de nuevo el 2026-12-11).

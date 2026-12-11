# NetSentinel

Plataforma de monitoreo de tráfico, consumo de ancho de banda y detección de amenazas
para una red propia o un laboratorio autorizado.

# Protocolo de trabajo (obligatorio)
Sigue docs/ENGINEERING_MANUAL.md. Resumen:
1. Clasifica la tarea (Nivel 1, 2 o 3) y dilo en una línea.
2. Analiza antes de editar: lee el código afectado y sus usos.
3. Planifica en proporción al nivel. En Nivel 3, espera mi conformidad.
4. Implementa una tarea a la vez, con el cambio mínimo.
5. Valida con los comandos del proyecto tras cada tarea.
6. Revisa el diff completo como si fuera un PR ajeno.
7. Cierra con el resumen y un estado por elemento:
   implementado / validado / parcialmente validado / pendiente.
Nunca: inventar resultados, eliminar o debilitar pruebas, desactivar
controles de seguridad, ejecutar comandos destructivos sin autorización.

# Reglas propias del proyecto
- Solo se captura tráfico de redes propias o de laboratorio autorizado.
- No se descifra tráfico cifrado: solo metadatos (IP, puertos, tamaños, tiempos, DNS, SNI).
- No se guardan payloads ni paquetes completos por defecto: solo metadatos y flujos agregados.
- El agente de captura es el único proceso con privilegios de red; la API y el frontend no.
- La API escucha en 127.0.0.1 por defecto y exige autenticación.
- La IA complementa las reglas de detección; nunca decide sola la clasificación de una alerta.
- Ningún dato de red sale del equipo sin una opción explícita activada por el usuario.

# Seguimiento
IMPLEMENTATION_PLAN.md, PROGRESS.md y DECISIONS.md en la raíz (proyecto de Nivel 3).

# Comandos del proyecto
Backend: ejecutar desde `backend/` (PowerShell). Venv en `backend/.venv` (`python -m venv .venv`,
luego `.\.venv\Scripts\python.exe -m pip install -e ".[dev]"`).
Frontend: ejecutar desde `frontend/` (`npm install` la primera vez).
- Infraestructura (desde la raíz, requiere `.env` y Docker en WSL, D-03):
  `wsl -d Ubuntu-22.04 -- docker compose up -d` · estado: `wsl -d Ubuntu-22.04 -- docker compose ps`
  (pendiente de validar: P-02 en PENDIENTES.md)
- Backend, pruebas: `.\.venv\Scripts\python.exe -m pytest`
- Backend, linter y tipos: `.\.venv\Scripts\python.exe -m ruff check .` ;
  `.\.venv\Scripts\python.exe -m ruff format --check .` ; `.\.venv\Scripts\python.exe -m mypy app tests`
- Backend, API: `.\.venv\Scripts\python.exe -m app.api` (escucha en 127.0.0.1:8000)
- Frontend, build: `npm run build` · pruebas: `npm test` · desarrollo: `npm run dev` (proxy /api → 127.0.0.1:8000)
- Frontend, linter y tipos: `npm run lint` (oxlint, D-15) ; `npm run typecheck` (tsc -b)
- Agente de captura: `.\.venv\Scripts\python.exe -m app.capture` (esqueleto; captura real en Fase 2)
- Worker: `.\.venv\Scripts\python.exe -m app.worker` (esqueleto; lógica en Fase 3)

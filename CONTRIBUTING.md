# Contribuir a NetSentinel

Gracias por tu interés. Antes de empezar:

1. **Uso responsable.** Las contribuciones no pueden añadir descifrado de tráfico, captura de
   payloads por defecto, ni nada que facilite usar la herramienta contra redes ajenas.
2. **Pruebas reproducibles.** Ninguna prueba puede depender de tráfico en vivo, privilegios o
   red: usa los pcaps deterministas de `tests/fixtures/` (se regeneran con
   `tests/fixtures/generate.py`) o crea paquetes con Scapy en la propia prueba.
3. **Una regla de detección nueva** necesita al menos una prueba que la dispara y otra con tráfico
   normal que no la dispara, y una entrada en `backend/app/detection/catalog.py`.
4. **Decisiones técnicas** relevantes se registran en `DECISIONS.md` (formato D-XX).

## Entorno
Sigue [docs/SETUP.md](docs/SETUP.md). Resumen: Python 3.12 con `backend/.venv` y
`pip install -e ".[dev]"`; Node 24 o superior con `npm install` en `frontend/`.

## Validación (lo mismo que ejecuta el CI)
Backend, desde `backend/`:
```powershell
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m ruff format --check .
.\.venv\Scripts\python.exe -m mypy app tests benchmarks
.\.venv\Scripts\python.exe -m pytest
```
Frontend, desde `frontend/`:
```powershell
npm run lint; npm run typecheck; npm test; npm run build
```
La prueba de integración con PostgreSQL se salta si no hay credenciales en `.env`; la del oráculo
tshark, si tshark no está instalado. En el CI se ejecutan las dos.

## Pull requests
- Un cambio por PR, con la descripción de qué cambia, por qué y cómo se ha validado.
- No debilites ni borres pruebas para que pasen; si una prueba estaba mal, explica por qué.
- No subas `.env`, `config/jwt_secret`, `config/iocs.json` ni capturas reales (`*.pcap` fuera
  de `tests/fixtures/` está ignorado por git).
- Código y API en inglés; textos para el usuario, documentación y comentarios en español.

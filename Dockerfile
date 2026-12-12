# Imagen opcional de la API y el worker (perfil "app" de docker-compose.yml, D-27).
# El agente de captura NO va en contenedor: necesita ver el tráfico real del equipo (D-01).

# --- Web compilada ---
FROM node:24-slim AS web
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# --- API y worker ---
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
# Sin privilegios: la API y el worker no capturan tráfico.
RUN useradd --create-home --uid 10001 netsentinel
WORKDIR /app/backend
COPY backend/ ./
# Instalación editable: la configuración ubica config/, reports/ y la web respecto a /app.
RUN pip install -e . && mkdir -p /app/config /app/reports && chown netsentinel /app/config /app/reports
COPY --from=web /src/frontend/dist /app/frontend/dist
USER netsentinel
EXPOSE 8000
CMD ["python", "-m", "app.api"]

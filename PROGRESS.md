# Progreso

Última actualización: 2026-12-08

## Estado general
| Fase | Estado |
|---|---|
| 1. Arquitectura y entorno | en curso: T-01, T-04, T-05, T-06 validadas; T-02 implementada; T-03 bloqueada por P-02 |
| 2–10 | pendiente |

## Fase 1
- Paso 1 (análisis): completado. Entorno inspeccionado; preguntas críticas respondidas
  (Docker Engine en WSL; agente nativo en Windows con Npcap; alcance solo este equipo;
  objetivo de recursos estándar → D-10).
- Paso 2 (plan): `IMPLEMENTATION_PLAN.md` y `DECISIONS.md` (D-01 a D-15) creados. Conformidad del usuario: 2026-12-08.
- Paso 3 (implementación):
  - T-01 base del repositorio: **validado** (`git check-ignore` correcto).
  - T-02 docker-compose: **implementado**; YAML verificado con PyYAML; `docker compose config` no ejecutado (sin Docker).
  - T-03 infraestructura en WSL: **pendiente**, bloqueada por P-02.
  - T-04 backend + `/api/v1/health`: **validado** (8 pruebas pytest superadas, ruff y mypy strict sin errores,
    arranque real: HTTP 200 y escucha solo en 127.0.0.1:8000).
  - T-05 entrypoints de agente y worker: **validado** (`--version` y ejecución sin argumentos con código 0).
  - T-06 frontend: **validado** (oxlint, `tsc -b`, 2 pruebas Vitest, build; proxy /api verificado con la API real).
  - T-07 comandos en CLAUDE.md: **en curso** (falta validar el comando de infraestructura).

## Incidencias registradas
- Logs con acentos corruptos al redirigir stderr en Windows (cp1252): se fuerza UTF-8 en `configure_logging`.
- `httpx` obsoleto para el TestClient de Starlette: sustituido por `httpx2`.
- La plantilla de Vite trae TypeScript 7 + oxlint en vez de ESLint: D-15 (pendiente de revisión del usuario).
- Un script de actualización de estados truncó `IMPLEMENTATION_PLAN.md` (regex demasiado amplia);
  detectado al revisar y restaurado completo (T-02 a T-07).

## Bloqueos y pendientes externos
Ver `PENDIENTES.md` (P-01 a P-05).

## Suposiciones no críticas adoptadas
- Repositorio público en GitHub con licencia MIT (se crea en la Fase 10; se puede cambiar).
- Nombres en código y API en inglés; documentación y comentarios para el usuario en español.
- Variables de entorno con prefijo `NS_`.
- Sin commits automáticos: el usuario decide cuándo hacer commit (se le propondrán mensajes).

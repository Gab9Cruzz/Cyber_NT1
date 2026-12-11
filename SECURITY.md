# Seguridad

## Informar de una vulnerabilidad
No abras un issue público. Usa **GitHub → Security → Report a vulnerability** (aviso privado) en
este repositorio, con los pasos para reproducirla y la versión afectada. Recibirás respuesta en
cuanto sea posible; las correcciones se publican con una nota en el historial de cambios.

## Modelo de seguridad
NetSentinel está pensado para **un único equipo o un laboratorio**, administrado por quien lo
instala. Estas son las garantías que el código aplica y que las pruebas comprueban:

| Control | Cómo se aplica |
|---|---|
| Separación de privilegios | Solo el agente de captura abre la interfaz de red (Npcap restringido a administradores en Windows, `cap_net_raw` en Linux). API y worker corren como usuario normal. |
| Sin payloads | El agente extrae metadatos (cabeceras, DNS, SNI, Host) y descarta el contenido; el evento no tiene campo para él. No se descifra nada. |
| API solo local | Escucha en `127.0.0.1` por defecto; otra dirección requiere `NS_API_HOST` explícito y deja un aviso en el log. |
| Defensa contra DNS rebinding | La API rechaza (400) peticiones cuyo `Host` no esté en `NS_ALLOWED_HOSTS` (por defecto `127.0.0.1`, `localhost`). |
| Autenticación | Todo salvo `/health` y `/auth/login` exige `Authorization: Bearer`. Contraseñas con argon2; JWT HS256 de 60 min con emisor y caducidad obligatorios. |
| Contraseña inicial | Generada al azar y mostrada una sola vez; el **servidor** bloquea la API (403) y el WebSocket hasta que se cambia. Mínimo 10 caracteres. |
| Fuerza bruta | 5 intentos fallidos por IP en 5 minutos → 429. Tiempo de respuesta igual para usuario inexistente. |
| WebSocket | El token viaja como subprotocolo (no en la URL, que acabaría en logs). Al no usar cookies, otra web no puede abrir el socket en tu nombre. |
| Sesiones | Cambiar la contraseña invalida todos los tokens emitidos antes (versión de sesión en el usuario y en el token); la sesión actual recibe un token nuevo. |
| Cabeceras | `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`. |
| CSP | La web servida por la API solo carga scripts, estilos y conexiones propios (`default-src 'self'`, sin `unsafe-inline`); un script inyectado no se ejecuta ni puede enviar datos fuera. Swagger UI (`/api/docs`) queda fuera porque necesita scripts en línea. |
| Exportaciones | CSV protegido contra inyección de fórmulas (los dominios capturados son datos no confiables). Descargas de informes limitadas a la carpeta `reports/`. |
| IA opcional | Desactivada por defecto. Si se activa, solo recibe agregados filtrados por lista blanca con IP y MAC eliminadas; los dominios solo con `NS_LLM_INCLUDE_DOMAINS=true`. Nunca decide la clasificación de una alerta. |
| Secretos | En `.env` y `config/jwt_secret`, ambos fuera de git. Infraestructura publicada solo en `127.0.0.1`, con contraseña en PostgreSQL y Redis. |
| Dependencias | `pip-audit` y `npm audit` en cada ejecución del CI. |

## Limitaciones conocidas
- Si sospechas de un robo de token, cambia la contraseña: invalida todas las sesiones. Cerrar
  sesión en el navegador solo borra el token de esa pestaña (no hay lista de revocación).
- El límite de intentos de login vive en memoria: se reinicia con la API.
- En Windows, `config/jwt_secret` se crea con los permisos heredados de la carpeta del proyecto
  (el modo 0600 solo aplica en Linux). Mantén el proyecto en tu perfil de usuario.
- La contraseña de Redis es visible en la línea de comandos del proceso dentro de su contenedor.
- El dashboard guarda el token en `sessionStorage` (se borra al cerrar la pestaña). React escapa
  todo el contenido mostrado; aun así, no instales extensiones de navegador no confiables.
- Exponer la API fuera de `127.0.0.1` no está pensado: no hay TLS propio. Si lo necesitas, ponla
  detrás de un proxy inverso con HTTPS y añade su nombre a `NS_ALLOWED_HOSTS`.

## Revisión realizada (Fase 10, 2026-12-11)
Revisión manual de autenticación, WebSocket, exportaciones, descargas, configuración y secretos,
más `pip-audit` y `npm audit` (0 vulnerabilidades conocidas). Hallazgos corregidos: el cambio de
contraseña inicial solo lo exigía el frontend (Fase 7, ahora también el servidor) y faltaba la
validación de `Host` frente a DNS rebinding (Fase 10).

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

### P-02: Instalar Docker Engine en WSL Ubuntu 22.04
- [ ] Abrir Ubuntu (`wsl -d Ubuntu-22.04`) y ejecutar:
  ```bash
  sudo apt-get update
  sudo apt-get install -y ca-certificates curl
  sudo install -m 0755 -d /etc/apt/keyrings
  sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  sudo chmod a+r /etc/apt/keyrings/docker.asc
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
    | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
  sudo apt-get update
  sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
  sudo usermod -aG docker $USER
  ```
- [ ] Cerrar WSL para aplicar el grupo: en PowerShell, `wsl --shutdown`.
- [ ] Comprobar (en PowerShell): `wsl -d Ubuntu-22.04 -- docker run --rm hello-world`
- **Bloquea:** T-03 (infraestructura healthy) y el cierre de la Fase 1.
- Añadido: 2026-12-08

### P-03: Instalar Npcap
- [ ] Descargar desde https://npcap.com e instalar marcando
  **"Restrict Npcap driver's access to Administrators only"** (D-05).
  Recomendado también: "Install Npcap in WinPcap API-compatible Mode".
- **Bloquea:** Fase 2 (captura en vivo). No hace falta para la Fase 1.
- Añadido: 2026-12-08

### P-04: Instalar Wireshark (incluye tshark)
- [ ] Instalar desde https://www.wireshark.org (si pregunta por Npcap, mantener el ya instalado).
- **Bloquea:** Fase 4 (validación de estadísticas contra tshark, D-11).
- Añadido: 2026-12-08

### P-05 (opcional): Corregir `.wslconfig`
- [ ] En `C:\Users\gabri\.wslconfig`, la clave `network.generateResolvConf` (línea 5) no es
  válida en ese archivo; pertenece a `/etc/wsl.conf` dentro de Ubuntu. Elimínala o muévela.
- **Bloquea:** nada (solo genera un aviso).
- Añadido: 2026-12-08

### P-06: Revisar la decisión D-15 (oxlint en lugar de ESLint)
- [ ] La plantilla actual de Vite usa TypeScript 7, incompatible con `typescript-eslint`.
  Se ha usado oxlint. Confirma si te vale o si prefieres ESLint bajando a TypeScript 5.x (ver `DECISIONS.md`).
- **Bloquea:** nada (el linter funciona); solo afecta al criterio literal "ESLint" de la Fase 1.
- Añadido: 2026-12-08

---

## Hechos

_(vacío)_

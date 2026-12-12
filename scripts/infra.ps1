<#
.SYNOPSIS
  Levanta, consulta o detiene la infraestructura de NetSentinel (PostgreSQL + Redis) en WSL (D-03).

.DESCRIPTION
  WSL apaga la distribución cuando ningún proceso de Windows la usa, y con ella Docker.
  "up" deja un proceso oculto (`sleep infinity`) que la mantiene encendida; "down" lo termina.

.EXAMPLE
  .\scripts\infra.ps1 up
  .\scripts\infra.ps1 status
  .\scripts\infra.ps1 down
#>
param(
    [ValidateSet('up', 'status', 'down')]
    [string]$Action = 'up',
    [string]$Distro = 'Ubuntu-22.04'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$marker = 'netsentinel-keepalive'

function Get-KeepAlive {
    Get-CimInstance Win32_Process -Filter "Name = 'wsl.exe'" |
        Where-Object { $_.CommandLine -like "*$marker*" }
}

Push-Location $root
try {
    switch ($Action) {
        'up' {
            if (-not (Test-Path (Join-Path $root '.env'))) {
                throw "Falta .env: copia .env.example a .env y cambia las contraseñas."
            }
            if (-not (Get-KeepAlive)) {
                # Start-Process une los argumentos sin comillas: el script de bash va entrecomillado.
                Start-Process -WindowStyle Hidden -FilePath 'wsl.exe' `
                    -ArgumentList "-d $Distro -- bash -c `"exec -a $marker sleep infinity`""
            }
            wsl -d $Distro -- docker compose up -d --wait
            if ($LASTEXITCODE -ne 0) { throw "docker compose up falló ($LASTEXITCODE)" }
            wsl -d $Distro -- docker compose ps
        }
        'status' {
            wsl -d $Distro -- docker compose ps
            $envVars = @{}
            Get-Content (Join-Path $root '.env') | Where-Object { $_ -match '^\s*NS_\w+=' } |
                ForEach-Object { $k, $v = $_ -split '=', 2; $envVars[$k.Trim()] = $v.Trim() }
            $pgPort = if ($envVars['NS_POSTGRES_PORT']) { $envVars['NS_POSTGRES_PORT'] } else { 5432 }
            $redisPort = if ($envVars['NS_REDIS_PORT']) { $envVars['NS_REDIS_PORT'] } else { 6379 }
            foreach ($port in $pgPort, $redisPort) {
                $ok = (Test-NetConnection 127.0.0.1 -Port $port -WarningAction SilentlyContinue).TcpTestSucceeded
                Write-Output "127.0.0.1:$port accesible desde Windows: $ok"
            }
        }
        'down' {
            wsl -d $Distro -- docker compose down
            Get-KeepAlive | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
        }
    }
}
finally {
    Pop-Location
}

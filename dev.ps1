$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

# Confianza en el certificado de OpenBao (debe definirse antes de iniciar Node)
$env:NODE_EXTRA_CA_CERTS = (Resolve-Path ".\docker\openbao\tls\server-cert.pem").Path

# Verifica que OpenBao esté activo y desellado
try {
    $raw = docker exec -e BAO_CACERT=/openbao/tls/server-cert.pem hortigen-openbao bao status -format=json 2>$null
    $bao = ($raw -join "`n") | ConvertFrom-Json
} catch {
    Write-Host "OpenBao no responde. Inicia el contenedor: docker start hortigen-openbao" -ForegroundColor Red
    exit 1
}

if ($bao.sealed) {
    Write-Host "OpenBao está SELLADO. Desella con 3 llaves (repite 3 veces):" -ForegroundColor Yellow
    Write-Host "docker exec -it -e BAO_CACERT=/openbao/tls/server-cert.pem hortigen-openbao bao operator unseal"
    exit 1
}

npm run dev

#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Instala o cs-windows-firewall-bouncer do CrowdSec.
    
.DESCRIPTION
    O bouncer e o componente que efetivamente BLOQUEIA IPs maliciosos
    no Windows Firewall com base nas decisoes do CrowdSec.
    
    Execute este script depois de ter o CrowdSec instalado e rodando.
    
.EXAMPLE
    .\Install-CrowdSecBouncer.ps1
#>

$ErrorActionPreference = "Stop"
$ProgressPreference    = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13

$WORK_DIR = "C:\SecurityStack\bouncer"

function Write-Step  { param($m) Write-Host "`e[97m[>>]`e[0m   $m" }
function Write-OK    { param($m) Write-Host "`e[92m[OK]`e[0m    $m" }
function Write-Warn  { param($m) Write-Host "`e[93m[AVISO]`e[0m $m" }
function Write-Info  { param($m) Write-Host "`e[96m[INFO]`e[0m  $m" }
function Write-Fail  { param($m) Write-Host "`e[91m[ERRO]`e[0m  $m" }

# -------------------------------------------------------
Write-Host ""
Write-Host "`e[1m`e[94m==> Instalador do CrowdSec Windows Firewall Bouncer`e[0m"
Write-Host ""

# Verifica CrowdSec rodando
$csSvc = Get-Service -Name "CrowdSec" -ErrorAction SilentlyContinue
if (-not $csSvc -or $csSvc.Status -ne "Running") {
    Write-Fail "CrowdSec nao esta rodando. Instale-o primeiro."
    exit 1
}
Write-OK "CrowdSec detectado: $($csSvc.Status)"

# Acha cscli
$cscli = Get-Command cscli.exe -ErrorAction SilentlyContinue
if (-not $cscli) {
    $cscli = Get-ChildItem "C:\Program Files\CrowdSec\cscli.exe" -ErrorAction SilentlyContinue
    if ($cscli) { $cscliPath = $cscli.FullName } else {
        Write-Fail "cscli.exe nao encontrado. Verifique a instalacao do CrowdSec."
        exit 1
    }
} else {
    $cscliPath = $cscli.Source
}
Write-OK "cscli: $cscliPath"

# Verifica se bouncer ja esta registrado
$bouncers = & $cscliPath bouncers list 2>&1 | Out-String
if ($bouncers -match "firewall|cs-firewall") {
    Write-OK "Bouncer de firewall ja registrado:"
    Write-Host $bouncers
    Write-Warn "Se o servico nao existe, desregistre com: cscli bouncers delete <nome>"
}

# Cria diretorio de trabalho
if (-not (Test-Path $WORK_DIR)) { New-Item -ItemType Directory -Path $WORK_DIR -Force | Out-Null }

# -------------------------------------------------------
Write-Step "Buscando versao mais recente via GitHub API..."

$downloadUrl = $null
$assetName   = $null

try {
    $apiResp = Invoke-RestMethod `
        -Uri "https://api.github.com/repos/crowdsecurity/cs-windows-firewall-bouncer/releases/latest" `
        -Headers @{ "User-Agent" = "CrowdSec-Bouncer-Installer" } `
        -TimeoutSec 20

    $tagName = $apiResp.tag_name
    Write-Info "Versao mais recente: $tagName"

    # Prefere o ZIP amd64
    $asset = $apiResp.assets | Where-Object {
        $_.name -like "*windows*amd64*" -or $_.name -like "*amd64*windows*"
    } | Select-Object -First 1

    if (-not $asset) {
        $asset = $apiResp.assets | Where-Object { $_.name -like "*.zip" } | Select-Object -First 1
    }

    if ($asset) {
        $downloadUrl = $asset.browser_download_url
        $assetName   = $asset.name
        Write-Info "Asset: $assetName"
        Write-Info "URL: $downloadUrl"
    }
} catch {
    Write-Warn "GitHub API falhou: $_"
}

# Fallback: URL conhecida da v0.0.26
if (-not $downloadUrl) {
    Write-Warn "Usando URL de fallback (v0.0.26)..."
    $downloadUrl = "https://github.com/crowdsecurity/cs-windows-firewall-bouncer/releases/download/v0.0.26/cs-windows-firewall-bouncer_v0.0.26_windows_amd64.zip"
    $assetName   = "cs-windows-firewall-bouncer_v0.0.26_windows_amd64.zip"
}

# -------------------------------------------------------
Write-Step "Baixando bouncer: $assetName"

$zipPath    = "$WORK_DIR\$assetName"
$extractDir = "$WORK_DIR\extracted"

try {
    (New-Object System.Net.WebClient).DownloadFile($downloadUrl, $zipPath)
    $sizeMB = [math]::Round((Get-Item $zipPath).Length / 1MB, 1)
    Write-OK "Download concluido: $sizeMB MB"
} catch {
    Write-Fail "Falha no download: $_"
    Write-Warn "Baixe manualmente de:"
    Write-Warn "  https://github.com/crowdsecurity/cs-windows-firewall-bouncer/releases"
    exit 1
}

# -------------------------------------------------------
Write-Step "Extraindo ZIP..."
if (Test-Path $extractDir) { Remove-Item $extractDir -Recurse -Force }
Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force

# Lista o conteudo extraido
$extracted = Get-ChildItem $extractDir -Recurse | Select-Object FullName, Length
Write-Info "Conteudo extraido:"
$extracted | ForEach-Object { Write-Info "  $($_.FullName)" }

# -------------------------------------------------------
# Procura instalador (pode ser .exe, .ps1, ou script .bat)
$installer = Get-ChildItem $extractDir -Filter "*.exe" -Recurse | 
    Where-Object { $_.Name -notlike "crowdsec*" } | 
    Select-Object -First 1

$psInstaller = Get-ChildItem $extractDir -Filter "install.ps1" -Recurse | Select-Object -First 1
$batInstaller = Get-ChildItem $extractDir -Filter "install.bat" -Recurse | Select-Object -First 1
$bouncerExe  = Get-ChildItem $extractDir -Filter "cs-windows-firewall-bouncer.exe" -Recurse | Select-Object -First 1

if (-not $bouncerExe) {
    $bouncerExe = Get-ChildItem $extractDir -Filter "*.exe" -Recurse | Select-Object -First 1
}

# -------------------------------------------------------
Write-Step "Instalando bouncer..."

$installSuccess = $false

# Opcao A: instalador PS1 dedicado
if ($psInstaller -and -not $installSuccess) {
    Write-Info "Usando instalador PowerShell: $($psInstaller.FullName)"
    try {
        & powershell.exe -ExecutionPolicy Bypass -File $psInstaller.FullName 2>&1 | 
            ForEach-Object { Write-Info "  $_" }
        $installSuccess = $true
        Write-OK "Instalador PS1 executado"
    } catch {
        Write-Warn "PS1 falhou: $_"
    }
}

# Opcao B: executavel com --install
if ($bouncerExe -and -not $installSuccess) {
    Write-Info "Usando executavel: $($bouncerExe.FullName)"

    # Instala no diretorio final
    $destDir = "C:\Program Files\CrowdSec\bouncers\firewall"
    if (-not (Test-Path $destDir)) { New-Item -ItemType Directory -Path $destDir -Force | Out-Null }
    Copy-Item $bouncerExe.FullName -Destination $destDir -Force

    # Copia config se existir
    $cfgTemplate = Get-ChildItem $extractDir -Filter "*.yaml" -Recurse | Select-Object -First 1
    if ($cfgTemplate) {
        Copy-Item $cfgTemplate.FullName -Destination "$destDir\cs-windows-firewall-bouncer.yaml" -Force
    }

    $bouncerDest = "$destDir\$($bouncerExe.Name)"

    # Gera API key para o bouncer
    Write-Step "Gerando API key para o bouncer..."
    $apiKey = $null
    try {
        $keyOut = & $cscliPath bouncers add cs-firewall-bouncer-win --key "" 2>&1 | Out-String
        # Extrai a chave da saida
        if ($keyOut -match "([a-f0-9]{64}|[A-Za-z0-9+/]{40,}={0,2})") {
            $apiKey = $Matches[1]
            Write-OK "API key gerada"
        } else {
            Write-Info "Saida bouncers add: $($keyOut.Trim())"
        }
    } catch {
        Write-Warn "Erro ao gerar API key: $_"
    }

    # Cria/atualiza config YAML do bouncer
    $bouncerConfig = @"
api_url: http://127.0.0.1:8080
api_key: $(if ($apiKey) { $apiKey } else { "SUBSTITUA_PELA_API_KEY" })
update_frequency: 10s
log_mode: file
log_dir: C:\ProgramData\CrowdSec\log
log_level: info
log_compression: true
log_max_size: 100
log_max_backups: 3
log_max_age: 30
deny_action: DROP
deny_log: true
deny_log_prefix: "crowdsec: "
blacklists_ipv4: crowdsec-blacklists
blacklists_ipv6: crowdsec6-blacklists
"@

    Set-Content "$destDir\cs-windows-firewall-bouncer.yaml" $bouncerConfig -Encoding UTF8
    Write-OK "Config do bouncer criada"

    # Registra como servico Windows
    Write-Step "Registrando como servico Windows..."
    $svcName = "cs-windows-firewall-bouncer"
    $existingSvc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if ($existingSvc) {
        Stop-Service $svcName -Force -ErrorAction SilentlyContinue
        & sc.exe delete $svcName 2>&1 | Out-Null
        Start-Sleep -Seconds 2
    }

    & sc.exe create $svcName `
        binPath= "`"$bouncerDest`" -c `"$destDir\cs-windows-firewall-bouncer.yaml`"" `
        start= auto `
        DisplayName= "CrowdSec Windows Firewall Bouncer" 2>&1 | Out-Null
    & sc.exe description $svcName "Bloqueia IPs maliciosos no Windows Firewall via CrowdSec" 2>&1 | Out-Null

    try {
        Start-Service $svcName
        Start-Sleep -Seconds 3
        $svcStatus = (Get-Service $svcName).Status
        Write-OK "Servico $svcName : $svcStatus"
        $installSuccess = $true
    } catch {
        Write-Warn "Erro ao iniciar servico: $_"
        Write-Warn "Tente manualmente: Start-Service $svcName"
    }
}

# -------------------------------------------------------
# Verifica regras do Windows Firewall criadas pelo bouncer
Write-Step "Verificando regras do Windows Firewall..."
$fwRules = Get-NetFirewallRule -DisplayName "crowdsec*" -ErrorAction SilentlyContinue
if ($fwRules) {
    Write-OK "$($fwRules.Count) regra(s) de firewall do CrowdSec encontrada(s)"
    $fwRules | Select-Object DisplayName, Action, Enabled | Format-Table -AutoSize | Out-String | 
        ForEach-Object { Write-Info $_ }
} else {
    Write-Info "Nenhuma regra de firewall ainda (normal se o bouncer acabou de iniciar)"
    Write-Info "As regras serao criadas automaticamente quando o CrowdSec detectar ameacas"
}

# -------------------------------------------------------
# Status final completo
Write-Host ""
Write-Host "`e[1m`e[94m==> STATUS FINAL`e[0m"
Write-Host ""

Write-Step "Servicos:"
Get-Service "CrowdSec", "cs-windows-firewall-bouncer" -ErrorAction SilentlyContinue | 
    Select-Object Name, Status, StartType | Format-Table -AutoSize | Out-String |
    ForEach-Object { Write-Host $_ }

Write-Step "Bouncers registrados no CrowdSec:"
& $cscliPath bouncers list 2>&1 | ForEach-Object { Write-Info $_ }

Write-Step "Metricas do CrowdSec:"
& $cscliPath metrics 2>&1 | Select-Object -First 20 | ForEach-Object { Write-Info $_ }

Write-Host ""
if ($installSuccess) {
    Write-Host "`e[92m`e[1m[SUCESSO] Bouncer instalado e ativo!`e[0m"
    Write-Host ""
    Write-Host "`e[96mComandos uteis:`e[0m"
    Write-Host "  cscli decisions list              # IPs atualmente bloqueados"
    Write-Host "  cscli alerts list                 # Alertas detectados"
    Write-Host "  cscli bouncers list               # Bouncers registrados"
    Write-Host "  cscli metrics                     # Metricas gerais"
    Write-Host "  Get-NetFirewallRule -DisplayName 'crowdsec*'  # Regras no firewall"
    Write-Host ""
    Write-Host "`e[93mPara testar (simula um ataque de forca bruta):`e[0m"
    Write-Host "  cscli decisions add --ip 1.2.3.4 --duration 1h --reason 'teste'"
    Write-Host "  Get-NetFirewallRule -DisplayName 'crowdsec*'  # deve aparecer a regra"
    Write-Host "  cscli decisions delete --ip 1.2.3.4           # remove o teste"
} else {
    Write-Host "`e[93m`e[1m[AVISO] Instalacao automatica nao concluida.`e[0m"
    Write-Host ""
    Write-Host "Opcoes manuais:"
    Write-Host "  1. Baixe de: https://github.com/crowdsecurity/cs-windows-firewall-bouncer/releases"
    Write-Host "  2. Execute o instalador como Administrador"
    Write-Host "  3. Ou use o winget: winget install CrowdSec.cs-windows-firewall-bouncer"
}
Write-Host ""

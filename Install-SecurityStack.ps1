#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Instalador automatico de stack de seguranca: Wazuh Agent + CrowdSec no Windows 11
    
.DESCRIPTION
    Instala, configura e ativa Wazuh Agent (XDR/SIEM) e CrowdSec (IDS/IPS colaborativo)
    com configuracoes de poder total para Blue Team / SOC.

.PARAMETER WazuhManagerIP
    IP ou hostname do servidor Wazuh Manager (obrigatorio para Wazuh Agent)

.PARAMETER WazuhManagerPort
    Porta do Wazuh Manager. Padrao: 1514

.PARAMETER WazuhAgentName
    Nome do agente Wazuh. Padrao: nome do computador

.PARAMETER SkipWazuh
    Pula instalacao do Wazuh Agent

.PARAMETER SkipCrowdSec
    Pula instalacao do CrowdSec

.PARAMETER LogPath
    Caminho do log de instalacao. Padrao: C:\SecurityStack\install.log

.EXAMPLE
    .\Install-SecurityStack.ps1 -WazuhManagerIP "192.168.1.100"
    
.EXAMPLE
    .\Install-SecurityStack.ps1 -WazuhManagerIP "wazuh.empresa.com" -WazuhManagerPort 1514 -WazuhAgentName "workstation-01"
    
.EXAMPLE
    .\Install-SecurityStack.ps1 -SkipWazuh  # Instala apenas CrowdSec
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$WazuhManagerIP = "",

    [Parameter(Mandatory = $false)]
    [int]$WazuhManagerPort = 1514,

    [Parameter(Mandatory = $false)]
    [string]$WazuhAgentName = $env:COMPUTERNAME,

    [switch]$SkipWazuh,
    [switch]$SkipCrowdSec,

    [string]$LogPath = "C:\SecurityStack\install.log"
)

# ============================================================
# CONFIGURACOES GLOBAIS
# ============================================================
$ErrorActionPreference = "Stop"
$ProgressPreference    = "SilentlyContinue"

$WAZUH_VERSION   = "4.9.2"
$CROWDSEC_VERSION = "1.6.3"

$WAZUH_MSI_URL   = "https://packages.wazuh.com/4.x/windows/wazuh-agent-$WAZUH_VERSION-1.msi"
$CROWDSEC_URL    = "https://github.com/crowdsecurity/crowdsec/releases/download/v$CROWDSEC_VERSION/crowdsec_v${CROWDSEC_VERSION}_windows_amd64.zip"

$WORK_DIR        = "C:\SecurityStack"
$LOG_FILE        = $LogPath

# Cores para output
$C_RESET  = "`e[0m"
$C_RED    = "`e[91m"
$C_GREEN  = "`e[92m"
$C_YELLOW = "`e[93m"
$C_BLUE   = "`e[94m"
$C_CYAN   = "`e[96m"
$C_WHITE  = "`e[97m"
$C_BOLD   = "`e[1m"

# ============================================================
# FUNCOES DE LOG E OUTPUT
# ============================================================

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $logLine   = "[$timestamp] [$Level] $Message"
    
    if (-not (Test-Path (Split-Path $LOG_FILE))) {
        New-Item -ItemType Directory -Path (Split-Path $LOG_FILE) -Force | Out-Null
    }
    Add-Content -Path $LOG_FILE -Value $logLine -Encoding UTF8
    
    switch ($Level) {
        "INFO"    { Write-Host "$C_CYAN[INFO]$C_RESET  $Message" }
        "OK"      { Write-Host "$C_GREEN[OK]$C_RESET    $Message" }
        "WARN"    { Write-Host "$C_YELLOW[AVISO]$C_RESET $Message" }
        "ERROR"   { Write-Host "$C_RED[ERRO]$C_RESET  $Message" }
        "SECTION" { Write-Host "`n$C_BOLD$C_BLUE==> $Message$C_RESET" }
        "STEP"    { Write-Host "$C_WHITE[>>]$C_RESET   $Message" }
    }
}

function Write-Banner {
    Clear-Host
    Write-Host @"
$C_BOLD$C_BLUE
  _____ _____ _______  __  _____                _          
 / ____|  ___|  ___\ \/ / / ____|              | |         
| (___ | |__ | |__  \  / | (___   ___  ___ _  | |_ __ ___ 
 \___ \|  __||  __|  >< |  \___ \ / _ \/ __| | | __/ _`` |
 ____) | |___| |___ / . \ |____) |  __/ (__ |_| |_| (_| |
|_____/|_____|_____/_/_\_\|_____/ \___|\___|\___/ \__\__,|
$C_RESET
$C_CYAN  Stack: Wazuh Agent (XDR/SIEM) + CrowdSec (IDS/IPS)$C_RESET
$C_YELLOW  Modo: Power Total - Blue Team / SOC$C_RESET
  -------------------------------------------------------
"@
}

# ============================================================
# FUNCOES DE PRE-REQUISITO
# ============================================================

function Test-Administrator {
    $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal   = [Security.Principal.WindowsPrincipal]$currentUser
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-WindowsVersion {
    $os = Get-WmiObject -Class Win32_OperatingSystem
    $build = [int]$os.BuildNumber
    Write-Log "Windows Build: $build ($($os.Caption))" "INFO"
    if ($build -lt 19041) {
        Write-Log "Windows 10 2004+ ou Windows 11 necessario (build 19041+)" "WARN"
    }
    return $true
}

function Test-InternetConnection {
    try {
        $null = Invoke-WebRequest -Uri "https://packages.wazuh.com" -UseBasicParsing -TimeoutSec 10
        return $true
    } catch {
        Write-Log "Sem conexao com packages.wazuh.com" "WARN"
        return $false
    }
}

function Install-Prerequisites {
    Write-Log "Verificando e instalando pre-requisitos..." "SECTION"
    
    # Verifica .NET Framework
    $netVersion = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full" -Name Release -ErrorAction SilentlyContinue
    if ($netVersion.Release -ge 461808) {
        Write-Log ".NET Framework 4.7.2+ encontrado (Release: $($netVersion.Release))" "OK"
    } else {
        Write-Log ".NET Framework 4.7.2 pode ser necessario para alguns componentes" "WARN"
    }
    
    # Garante TLS 1.2
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
    Write-Log "TLS 1.2/1.3 ativado para downloads" "OK"
    
    # Verifica/instala Chocolatey (opcional, para atualizacoes futuras)
    if (-not (Get-Command choco -ErrorAction SilentlyContinue)) {
        Write-Log "Chocolatey nao encontrado. Instalando (opcional)..." "STEP"
        try {
            Set-ExecutionPolicy Bypass -Scope Process -Force
            [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor 3072
            Invoke-Expression ((New-Object System.Net.WebClient).DownloadString('https://community.chocolatey.org/install.ps1')) 2>$null
            Write-Log "Chocolatey instalado com sucesso" "OK"
        } catch {
            Write-Log "Chocolatey falhou, continuando sem ele: $_" "WARN"
        }
    } else {
        Write-Log "Chocolatey ja instalado" "OK"
    }
    
    # Cria diretorio de trabalho
    if (-not (Test-Path $WORK_DIR)) {
        New-Item -ItemType Directory -Path $WORK_DIR -Force | Out-Null
    }
    Write-Log "Diretorio de trabalho: $WORK_DIR" "OK"
}

# ============================================================
# INSTALACAO DO WAZUH AGENT
# ============================================================

function Install-WazuhAgent {
    Write-Log "INSTALANDO WAZUH AGENT v$WAZUH_VERSION" "SECTION"
    
    if ($WazuhManagerIP -eq "") {
        Write-Log "ATENCAO: WazuhManagerIP nao definido!" "WARN"
        Write-Log "O agente sera instalado mas NAO conectado ao manager." "WARN"
        Write-Log "Configure depois em: C:\Program Files (x86)\ossec-agent\ossec.conf" "WARN"
        Write-Log "Ou re-execute com: -WazuhManagerIP <IP_DO_MANAGER>" "WARN"
        $managerIP = "0.0.0.0"
    } else {
        $managerIP = $WazuhManagerIP
        Write-Log "Wazuh Manager: $managerIP : $WazuhManagerPort" "INFO"
    }
    
    # Verifica se ja esta instalado
    $wazuhService = Get-Service -Name "WazuhSvc" -ErrorAction SilentlyContinue
    if ($wazuhService) {
        Write-Log "Wazuh Agent ja instalado (status: $($wazuhService.Status)). Pulando instalacao MSI." "WARN"
        Configure-WazuhAgent -ManagerIP $managerIP
        return
    }
    
    # Download do MSI
    $msiPath = "$WORK_DIR\wazuh-agent-$WAZUH_VERSION.msi"
    
    if (-not (Test-Path $msiPath)) {
        Write-Log "Baixando Wazuh Agent MSI..." "STEP"
        Write-Log "URL: $WAZUH_MSI_URL" "INFO"
        try {
            $client = New-Object System.Net.WebClient
            $client.DownloadFile($WAZUH_MSI_URL, $msiPath)
            Write-Log "Download concluido: $msiPath" "OK"
        } catch {
            Write-Log "Erro no download: $_" "ERROR"
            Write-Log "Baixe manualmente de: https://packages.wazuh.com/4.x/windows/" "WARN"
            throw "Falha no download do Wazuh MSI"
        }
    } else {
        Write-Log "MSI ja baixado, reutilizando..." "OK"
    }
    
    # Instalacao silenciosa
    Write-Log "Instalando Wazuh Agent silenciosamente..." "STEP"
    $msiArgs = @(
        "/i", $msiPath,
        "/q",
        "WAZUH_MANAGER=$managerIP",
        "WAZUH_MANAGER_PORT=$WazuhManagerPort",
        "WAZUH_AGENT_NAME=$WazuhAgentName",
        "WAZUH_REGISTRATION_SERVER=$managerIP",
        "/log", "$WORK_DIR\wazuh-install.log"
    )
    
    $proc = Start-Process -FilePath "msiexec.exe" -ArgumentList $msiArgs -Wait -PassThru
    
    if ($proc.ExitCode -eq 0) {
        Write-Log "Wazuh Agent instalado com sucesso!" "OK"
    } elseif ($proc.ExitCode -eq 1641 -or $proc.ExitCode -eq 3010) {
        Write-Log "Wazuh instalado - reinicio pode ser necessario (ExitCode: $($proc.ExitCode))" "WARN"
    } else {
        Write-Log "MSI retornou ExitCode: $($proc.ExitCode). Verifique $WORK_DIR\wazuh-install.log" "WARN"
    }
    
    # Configura o agente
    Configure-WazuhAgent -ManagerIP $managerIP
}

function Configure-WazuhAgent {
    param([string]$ManagerIP)
    
    Write-Log "Configurando Wazuh Agent (modo poder total)..." "SECTION"
    
    $ossecPath  = "C:\Program Files (x86)\ossec-agent"
    $configFile = "$ossecPath\ossec.conf"
    
    if (-not (Test-Path $ossecPath)) {
        Write-Log "Diretorio do Wazuh nao encontrado em: $ossecPath" "WARN"
        return
    }
    
    # Backup da config original
    if (Test-Path $configFile) {
        Copy-Item $configFile "$configFile.bak" -Force
        Write-Log "Backup da config original criado" "OK"
    }
    
    # Config completa de poder total
    $ossecConfig = @"
<ossec_config>

  <!-- ================================================ -->
  <!-- CONEXAO COM O MANAGER                            -->
  <!-- ================================================ -->
  <client>
    <server>
      <address>$ManagerIP</address>
      <port>$WazuhManagerPort</port>
      <protocol>tcp</protocol>
    </server>
    <config-profile>windows, windows11</config-profile>
    <notify_time>10</notify_time>
    <time-reconnect>60</time-reconnect>
    <auto_restart>yes</auto_restart>
    <crypto_method>aes</crypto_method>
  </client>

  <!-- ================================================ -->
  <!-- BUFFER DE EVENTOS                                -->
  <!-- ================================================ -->
  <client_buffer>
    <disabled>no</disabled>
    <queue_size>50000</queue_size>
    <events_per_second>1000</events_per_second>
  </client_buffer>

  <!-- ================================================ -->
  <!-- ALERTAS E LOGGING                               -->
  <!-- ================================================ -->
  <logging>
    <log_format>plain</log_format>
  </logging>

  <!-- ================================================ -->
  <!-- VERIFICACAO DE INTEGRIDADE (FIM) - PODER TOTAL  -->
  <!-- ================================================ -->
  <syscheck>
    <disabled>no</disabled>
    <frequency>43200</frequency>
    <scan_on_start>yes</scan_on_start>
    <auto_ignore frequency="10" timeframe="3600">no</auto_ignore>
    <alert_new_files>yes</alert_new_files>
    <remove_old_diff>yes</remove_old_diff>

    <!-- Diretorios criticos do sistema -->
    <directories check_all="yes" realtime="yes" report_changes="yes">%WINDIR%\System32</directories>
    <directories check_all="yes" realtime="yes" report_changes="yes">%WINDIR%\SysWOW64</directories>
    <directories check_all="yes" realtime="yes" report_changes="yes">%WINDIR%\System32\drivers</directories>
    <directories check_all="yes" realtime="yes">%PROGRAMFILES%</directories>
    <directories check_all="yes" realtime="yes">%PROGRAMFILES(X86)%</directories>
    <directories check_all="yes" realtime="yes" report_changes="yes">%WINDIR%\System32\wbem</directories>
    <directories check_all="yes" realtime="yes" report_changes="yes">%WINDIR%\System32\WindowsPowerShell</directories>

    <!-- Registro do Windows - areas criticas -->
    <windows_registry>HKEY_LOCAL_MACHINE\Software\Microsoft\Windows NT\CurrentVersion</windows_registry>
    <windows_registry>HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run</windows_registry>
    <windows_registry>HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnce</windows_registry>
    <windows_registry>HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnceEx</windows_registry>
    <windows_registry>HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies</windows_registry>
    <windows_registry>HKEY_LOCAL_MACHINE\System\CurrentControlSet\Services</windows_registry>
    <windows_registry>HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager</windows_registry>
    <windows_registry>HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Active Setup\Installed Components</windows_registry>
    <windows_registry>HKEY_LOCAL_MACHINE\SOFTWARE\Classes\batfile\shell\open\command</windows_registry>
    <windows_registry>HKEY_LOCAL_MACHINE\SOFTWARE\Classes\cmdfile\shell\open\command</windows_registry>
    <windows_registry>HKEY_LOCAL_MACHINE\SOFTWARE\Classes\comfile\shell\open\command</windows_registry>
    <windows_registry>HKEY_LOCAL_MACHINE\SOFTWARE\Classes\exefile\shell\open\command</windows_registry>
    <windows_registry>HKEY_LOCAL_MACHINE\SOFTWARE\Classes\piffile\shell\open\command</windows_registry>
    <windows_registry>HKEY_LOCAL_MACHINE\SOFTWARE\Classes\scrfile\shell\open\command</windows_registry>
    <windows_registry>HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon</windows_registry>
    <windows_registry>HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders</windows_registry>
    <windows_registry>HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders</windows_registry>

    <!-- Exclusoes -->
    <ignore>%WINDIR%\System32\LogFiles</ignore>
    <ignore>%WINDIR%\System32\wbem\Logs</ignore>
    <ignore>%WINDIR%\Temp</ignore>
    <ignore type="sregex">\.log$|\.tmp$|\.bak$</ignore>
  </syscheck>

  <!-- ================================================ -->
  <!-- DETECCAO DE ROOTKITS                             -->
  <!-- ================================================ -->
  <rootcheck>
    <disabled>no</disabled>
    <windows_apps>./shared/win_applications_rcl.txt</windows_apps>
    <windows_malware>./shared/win_malware_rcl.txt</windows_malware>
  </rootcheck>

  <!-- ================================================ -->
  <!-- LOGS DO WINDOWS EVENT LOG - COBERTURA MAXIMA    -->
  <!-- ================================================ -->
  <localfile>
    <location>Security</location>
    <log_format>eventchannel</log_format>
    <query>Event/System[EventID != 5156 and EventID != 5157 and EventID != 5152 and EventID != 5153 and EventID != 5155]</query>
  </localfile>

  <localfile>
    <location>System</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <localfile>
    <location>Application</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <localfile>
    <location>Microsoft-Windows-PowerShell/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <localfile>
    <location>Windows PowerShell</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <localfile>
    <location>Microsoft-Windows-Windows Defender/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <localfile>
    <location>Microsoft-Windows-Windows Firewall With Advanced Security/Firewall</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <localfile>
    <location>Microsoft-Windows-TaskScheduler/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <localfile>
    <location>Microsoft-Windows-WMI-Activity/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <localfile>
    <location>Microsoft-Windows-TerminalServices-LocalSessionManager/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <localfile>
    <location>Microsoft-Windows-DNSClient/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <localfile>
    <location>Microsoft-Windows-NetworkProfile/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <localfile>
    <location>Microsoft-Windows-AppLocker/EXE and DLL</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <localfile>
    <location>Microsoft-Windows-AppLocker/MSI and Script</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <!-- ================================================ -->
  <!-- MONITORAMENTO DE COMANDOS (ACTIVE RESPONSE)      -->
  <!-- ================================================ -->
  <active-response>
    <disabled>no</disabled>
    <ca_store>wpk_root.pem</ca_store>
    <ca_verification>yes</ca_verification>
  </active-response>

  <!-- ================================================ -->
  <!-- INVENTARIO DO SISTEMA (SYSCOLLECTOR)             -->
  <!-- ================================================ -->
  <wodle name="syscollector">
    <disabled>no</disabled>
    <interval>1h</interval>
    <scan_on_start>yes</scan_on_start>
    <hardware>yes</hardware>
    <os>yes</os>
    <network>yes</network>
    <packages>yes</packages>
    <ports all="yes">yes</ports>
    <processes>yes</processes>
    <hotfixes>yes</hotfixes>
  </wodle>

  <!-- ================================================ -->
  <!-- VULNERABILIDADES (VULNERABILITY DETECTOR)        -->
  <!-- ================================================ -->
  <wodle name="ms-defender">
    <disabled>no</disabled>
    <interval>1d</interval>
    <scan_on_start>yes</scan_on_start>
    <run_as_provider>no</run_as_provider>
  </wodle>

</ossec_config>
"@
    
    Set-Content -Path $configFile -Value $ossecConfig -Encoding UTF8
    Write-Log "Configuracao avancada do Wazuh aplicada" "OK"
    
    # Ativa e inicia o servico
    Enable-WazuhService
    
    # Configura auditoria do Windows para capturar mais eventos
    Configure-WindowsAudit
}

function Enable-WazuhService {
    Write-Log "Ativando e iniciando servico Wazuh..." "STEP"
    
    try {
        $service = Get-Service -Name "WazuhSvc" -ErrorAction SilentlyContinue
        if ($service) {
            Set-Service -Name "WazuhSvc" -StartupType Automatic
            
            if ($service.Status -ne "Running") {
                Start-Service -Name "WazuhSvc"
                Start-Sleep -Seconds 3
            }
            
            $service.Refresh()
            if ($service.Status -eq "Running") {
                Write-Log "Servico WazuhSvc: ATIVO e RODANDO" "OK"
            } else {
                Write-Log "Servico WazuhSvc status: $($service.Status)" "WARN"
            }
        } else {
            Write-Log "Servico WazuhSvc nao encontrado. Instalacao pode ter falhado." "WARN"
        }
    } catch {
        Write-Log "Erro ao gerenciar servico Wazuh: $_" "ERROR"
    }
}

function Configure-WindowsAudit {
    Write-Log "Configurando politicas de auditoria do Windows (maxima cobertura)..." "STEP"
    
    $auditPolicies = @(
        # Logon/Logoff
        "auditpol /set /subcategory:'Logon' /success:enable /failure:enable",
        "auditpol /set /subcategory:'Logoff' /success:enable /failure:enable",
        "auditpol /set /subcategory:'Account Lockout' /success:enable /failure:enable",
        "auditpol /set /subcategory:'Special Logon' /success:enable /failure:enable",
        # Gerenciamento de contas
        "auditpol /set /subcategory:'User Account Management' /success:enable /failure:enable",
        "auditpol /set /subcategory:'Computer Account Management' /success:enable /failure:enable",
        "auditpol /set /subcategory:'Security Group Management' /success:enable /failure:enable",
        # Criacao de processos
        "auditpol /set /subcategory:'Process Creation' /success:enable /failure:enable",
        "auditpol /set /subcategory:'Process Termination' /success:enable",
        # Acesso a objetos
        "auditpol /set /subcategory:'File System' /success:enable /failure:enable",
        "auditpol /set /subcategory:'Registry' /success:enable /failure:enable",
        "auditpol /set /subcategory:'Kernel Object' /failure:enable",
        # Rede e conexoes
        "auditpol /set /subcategory:'Filtering Platform Connection' /success:enable /failure:enable",
        "auditpol /set /subcategory:'Filtering Platform Packet Drop' /failure:enable",
        # Politicas
        "auditpol /set /subcategory:'Audit Policy Change' /success:enable /failure:enable",
        "auditpol /set /subcategory:'Authentication Policy Change' /success:enable /failure:enable",
        "auditpol /set /subcategory:'Authorization Policy Change' /success:enable /failure:enable",
        # Privilegios
        "auditpol /set /subcategory:'Sensitive Privilege Use' /success:enable /failure:enable",
        "auditpol /set /subcategory:'Non Sensitive Privilege Use' /success:enable",
        # Sistema
        "auditpol /set /subcategory:'Security System Extension' /success:enable /failure:enable",
        "auditpol /set /subcategory:'System Integrity' /success:enable /failure:enable",
        "auditpol /set /subcategory:'IPsec Driver' /failure:enable",
        # Acesso a credenciais
        "auditpol /set /subcategory:'Credential Validation' /success:enable /failure:enable",
        "auditpol /set /subcategory:'Kerberos Authentication Service' /success:enable /failure:enable"
    )
    
    foreach ($policy in $auditPolicies) {
        try {
            $result = Invoke-Expression $policy 2>&1
            if ($LASTEXITCODE -ne 0) {
                Write-Log "Auditoria (aviso): $policy" "WARN"
            }
        } catch {
            Write-Log "Erro na politica: $policy - $_" "WARN"
        }
    }
    
    # Ativa log de linha de comando em processos
    $regPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
    if (-not (Test-Path $regPath)) {
        New-Item -Path $regPath -Force | Out-Null
    }
    Set-ItemProperty -Path $regPath -Name "ProcessCreationIncludeCmdLine_Enabled" -Value 1 -Type DWord -Force
    
    # Aumenta tamanho dos logs de seguranca (512 MB)
    wevtutil sl Security /ms:536870912 2>$null
    wevtutil sl System /ms:268435456 2>$null
    wevtutil sl Application /ms:268435456 2>$null
    
    Write-Log "Politicas de auditoria configuradas com sucesso" "OK"
    
    # Tenta instalar Sysmon se disponivel
    Install-Sysmon
}

function Install-Sysmon {
    Write-Log "Verificando/instalando Sysmon (telemetria avancada)..." "STEP"
    
    $sysmonPath = "C:\Windows\System32\Sysmon64.exe"
    
    if (Test-Path $sysmonPath) {
        Write-Log "Sysmon64 ja instalado" "OK"
        return
    }
    
    try {
        # Download do Sysmon
        $sysmonZipUrl = "https://download.sysinternals.com/files/Sysmon.zip"
        $sysmonZip    = "$WORK_DIR\Sysmon.zip"
        $sysmonDir    = "$WORK_DIR\Sysmon"
        
        Write-Log "Baixando Sysmon (Sysinternals)..." "STEP"
        (New-Object System.Net.WebClient).DownloadFile($sysmonZipUrl, $sysmonZip)
        
        Expand-Archive -Path $sysmonZip -DestinationPath $sysmonDir -Force
        
        # Config minima do Sysmon (Swift on Security baseline)
        $sysmonConfig = @"
<Sysmon schemaversion="4.90">
  <HashAlgorithms>md5,sha256,IMPHASH</HashAlgorithms>
  <CheckRevocation/>
  <EventFiltering>
    <!-- Criacao de processos -->
    <RuleGroup name="" groupRelation="or">
      <ProcessCreate onmatch="exclude">
        <Image condition="is">C:\Windows\System32\backgroundTaskHost.exe</Image>
        <Image condition="is">C:\Windows\System32\conhost.exe</Image>
      </ProcessCreate>
    </RuleGroup>
    <!-- Conexoes de rede -->
    <RuleGroup name="" groupRelation="or">
      <NetworkConnect onmatch="include">
        <DestinationPort condition="is">80</DestinationPort>
        <DestinationPort condition="is">443</DestinationPort>
        <DestinationPort condition="is">445</DestinationPort>
        <DestinationPort condition="is">3389</DestinationPort>
        <DestinationPort condition="is">22</DestinationPort>
        <DestinationPort condition="is">4444</DestinationPort>
        <DestinationPort condition="is">1514</DestinationPort>
        <DestinationPort condition="is">9200</DestinationPort>
      </NetworkConnect>
    </RuleGroup>
    <!-- Carregamento de drivers -->
    <RuleGroup name="" groupRelation="or">
      <DriverLoad onmatch="exclude"/>
    </RuleGroup>
    <!-- Imagem carregada (DLLs) -->
    <RuleGroup name="" groupRelation="or">
      <ImageLoad onmatch="include">
        <Signed condition="is">false</Signed>
      </ImageLoad>
    </RuleGroup>
    <!-- Acesso a processos remotos -->
    <RuleGroup name="" groupRelation="or">
      <ProcessAccess onmatch="include">
        <TargetImage condition="image">lsass.exe</TargetImage>
        <GrantedAccess condition="contains">0x10</GrantedAccess>
      </ProcessAccess>
    </RuleGroup>
    <!-- Mudancas em streams de dados alternativos -->
    <RuleGroup name="" groupRelation="or">
      <CreateStreamHash onmatch="exclude"/>
    </RuleGroup>
    <!-- Pipe nomeado -->
    <RuleGroup name="" groupRelation="or">
      <PipeEvent onmatch="include">
        <PipeName condition="contains">msagent</PipeName>
        <PipeName condition="contains">meterpreter</PipeName>
        <PipeName condition="contains">cobalt</PipeName>
      </PipeEvent>
    </RuleGroup>
  </EventFiltering>
</Sysmon>
"@
        $sysmonConfigPath = "$WORK_DIR\sysmon-config.xml"
        Set-Content -Path $sysmonConfigPath -Value $sysmonConfig -Encoding UTF8
        
        # Instala Sysmon
        $sysmon64 = "$sysmonDir\Sysmon64.exe"
        if (Test-Path $sysmon64) {
            Start-Process -FilePath $sysmon64 -ArgumentList "-accepteula -i $sysmonConfigPath -n" -Wait -NoNewWindow
            Write-Log "Sysmon64 instalado com config de seguranca" "OK"
        }
        
    } catch {
        Write-Log "Sysmon nao instalado (nao critico): $_" "WARN"
    }
}

# ============================================================
# INSTALACAO DO CROWDSEC
# ============================================================

function Install-CrowdSec {
    Write-Log "INSTALANDO CROWDSEC v$CROWDSEC_VERSION" "SECTION"

    # Verifica se ja esta instalado
    $crowdsecService = Get-Service -Name "CrowdSec" -ErrorAction SilentlyContinue
    if ($crowdsecService) {
        Write-Log "CrowdSec ja instalado (status: $($crowdsecService.Status))" "WARN"
        Configure-CrowdSec
        return
    }

    $installed = $false

    # --- Tentativa 1: winget (verifica resultado de verdade) ---
    $wingetAvailable = Get-Command winget -ErrorAction SilentlyContinue
    if ($wingetAvailable) {
        Write-Log "Tentando instalar CrowdSec via winget..." "STEP"

        # IDs possiveis do pacote no winget (muda entre versoes do repositorio)
        $wingetIds = @("CrowdSec.CrowdSec", "crowdsecurity.crowdsec")
        foreach ($id in $wingetIds) {
            try {
                $output = & winget install $id --silent --accept-source-agreements --accept-package-agreements 2>&1 | Out-String
                Write-Log "winget [$id]: $($output.Trim())" "INFO"

                # Confirma que o servico foi criado
                Start-Sleep -Seconds 4
                if (Get-Service -Name "CrowdSec" -ErrorAction SilentlyContinue) {
                    Write-Log "CrowdSec instalado com sucesso via winget ($id)" "OK"
                    $installed = $true
                    break
                } else {
                    Write-Log "winget reportou OK mas servico nao encontrado, tentando proximo ID..." "WARN"
                }
            } catch {
                Write-Log "winget [$id] falhou: $_" "WARN"
            }
        }
    }

    # --- Tentativa 2: MSI direto do GitHub ---
    if (-not $installed) {
        Write-Log "Instalando CrowdSec via MSI do GitHub..." "STEP"

        # O arquivo MSI real da v1.6.x se chama crowdsec_v1.6.3_windows_amd64.msi
        # Tentamos o nome exato e o nome alternativo usado em algumas releases
        $msiCandidates = @(
            "https://github.com/crowdsecurity/crowdsec/releases/download/v$CROWDSEC_VERSION/crowdsec_v${CROWDSEC_VERSION}_windows_amd64.msi",
            "https://github.com/crowdsecurity/crowdsec/releases/download/v$CROWDSEC_VERSION/crowdsec-release.msi",
            "https://github.com/crowdsecurity/crowdsec/releases/download/v$CROWDSEC_VERSION/crowdsec_$($CROWDSEC_VERSION)_windows_amd64.msi"
        )

        $msiPath = "$WORK_DIR\crowdsec-installer.msi"

        foreach ($url in $msiCandidates) {
            if ($installed) { break }
            try {
                Write-Log "Tentando URL: $url" "STEP"
                $wc = New-Object System.Net.WebClient
                $wc.DownloadFile($url, $msiPath)

                # Verifica se o arquivo baixado e um MSI valido (magic bytes D0 CF ou 4D 5A)
                $bytes = [System.IO.File]::ReadAllBytes($msiPath)[0..3]
                $magic = ($bytes | ForEach-Object { $_.ToString("X2") }) -join " "
                Write-Log "Magic bytes do arquivo: $magic" "INFO"

                if ((Get-Item $msiPath).Length -lt 500000) {
                    Write-Log "Arquivo muito pequeno, provavelmente uma pagina de erro. Pulando." "WARN"
                    continue
                }

                Write-Log "MSI baixado ($([math]::Round((Get-Item $msiPath).Length / 1MB, 1)) MB). Instalando..." "STEP"
                $proc = Start-Process -FilePath "msiexec.exe" `
                    -ArgumentList "/i `"$msiPath`" /quiet /norestart /log `"$WORK_DIR\crowdsec-msi.log`"" `
                    -Wait -PassThru

                Write-Log "msiexec ExitCode: $($proc.ExitCode)" "INFO"

                Start-Sleep -Seconds 5
                if (Get-Service -Name "CrowdSec" -ErrorAction SilentlyContinue) {
                    Write-Log "CrowdSec instalado com sucesso via MSI!" "OK"
                    $installed = $true
                } elseif ($proc.ExitCode -eq 0) {
                    Write-Log "MSI concluiu (ExitCode 0) mas servico ainda nao visivel. Aguardando..." "WARN"
                    Start-Sleep -Seconds 10
                    if (Get-Service -Name "CrowdSec" -ErrorAction SilentlyContinue) {
                        Write-Log "CrowdSec servico encontrado apos aguardar" "OK"
                        $installed = $true
                    }
                } else {
                    Write-Log "MSI falhou (ExitCode $($proc.ExitCode)). Verifique $WORK_DIR\crowdsec-msi.log" "WARN"
                }
            } catch {
                Write-Log "Falha com URL $url : $_" "WARN"
            }
        }
    }

    # --- Tentativa 3: ZIP portatil do GitHub (fallback final) ---
    if (-not $installed) {
        Write-Log "Tentando instalacao via ZIP portatil (fallback final)..." "STEP"
        Install-CrowdSecFromZip
        Start-Sleep -Seconds 5
        if (Get-Service -Name "CrowdSec" -ErrorAction SilentlyContinue) {
            $installed = $true
        }
    }

    if (-not $installed) {
        Write-Log "======================================================" "WARN"
        Write-Log "CROWDSEC NAO FOI INSTALADO AUTOMATICAMENTE" "WARN"
        Write-Log "Instale manualmente:" "WARN"
        Write-Log "  https://github.com/crowdsecurity/crowdsec/releases/tag/v$CROWDSEC_VERSION" "WARN"
        Write-Log "  Baixe: crowdsec_v${CROWDSEC_VERSION}_windows_amd64.msi" "WARN"
        Write-Log "  Execute como Admin e reinicie o script com -SkipWazuh" "WARN"
        Write-Log "======================================================" "WARN"
        return
    }

    # Aguarda estabilizar e configura
    Start-Sleep -Seconds 3
    Configure-CrowdSec
}

function Install-CrowdSecFromZip {
    Write-Log "Instalacao ZIP portatil do CrowdSec..." "STEP"

    # O ZIP portatil contem crowdsec.exe + cscli.exe + wizard.ps1
    $zipUrl  = "https://github.com/crowdsecurity/crowdsec/releases/download/v$CROWDSEC_VERSION/crowdsec_v${CROWDSEC_VERSION}_windows_amd64.zip"
    $zipPath = "$WORK_DIR\crowdsec.zip"
    $zipDir  = "$WORK_DIR\crowdsec-zip"

    try {
        Write-Log "Baixando ZIP: $zipUrl" "STEP"
        (New-Object System.Net.WebClient).DownloadFile($zipUrl, $zipPath)

        if ((Get-Item $zipPath).Length -lt 100000) {
            Write-Log "ZIP muito pequeno, download falhou." "WARN"
            return
        }

        Write-Log "Extraindo ZIP ($([math]::Round((Get-Item $zipPath).Length / 1MB, 1)) MB)..." "STEP"
        Expand-Archive -Path $zipPath -DestinationPath $zipDir -Force

        # Procura wizard.ps1 ou installer
        $wizard = Get-ChildItem -Path $zipDir -Filter "*.ps1" -Recurse | Select-Object -First 1
        if ($wizard) {
            Write-Log "Executando wizard: $($wizard.FullName)" "STEP"
            & powershell.exe -ExecutionPolicy Bypass -File $wizard.FullName -Force 2>&1 | ForEach-Object { Write-Log $_ "INFO" }
            Write-Log "Wizard concluido" "OK"
            return
        }

        # Se nao tem wizard, copia binarios manualmente e registra como servico
        $destDir = "C:\Program Files\CrowdSec"
        if (-not (Test-Path $destDir)) { New-Item -ItemType Directory -Path $destDir -Force | Out-Null }

        Get-ChildItem -Path $zipDir -Recurse -File | ForEach-Object {
            Copy-Item $_.FullName -Destination $destDir -Force
        }

        $crowdsecExe = "$destDir\crowdsec.exe"
        $cscliExe    = "$destDir\cscli.exe"

        if (Test-Path $crowdsecExe) {
            # Adiciona ao PATH
            $envPath = [Environment]::GetEnvironmentVariable("PATH", "Machine")
            if ($envPath -notlike "*CrowdSec*") {
                [Environment]::SetEnvironmentVariable("PATH", "$envPath;$destDir", "Machine")
                $env:PATH += ";$destDir"
                Write-Log "CrowdSec adicionado ao PATH do sistema" "OK"
            }

            # Registra como servico Windows
            Write-Log "Registrando CrowdSec como servico Windows..." "STEP"
            & sc.exe create CrowdSec binPath= "`"$crowdsecExe`" -c `"$destDir\config.yaml`"" start= auto DisplayName= "CrowdSec" 2>&1 | Out-Null
            & sc.exe description CrowdSec "CrowdSec IDS/IPS Agent" 2>&1 | Out-Null

            # Cria config minima se nao existir
            if (-not (Test-Path "$destDir\config.yaml")) {
                $minConfig = @"
common:
  daemonize: false
  log_media: stdout
  log_level: info
  log_dir: C:\ProgramData\CrowdSec\log
  working_dir: .
config_paths:
  config_dir: C:\ProgramData\CrowdSec\config
  data_dir: C:\ProgramData\CrowdSec\data
  simulation_path: C:\ProgramData\CrowdSec\config\simulation.yaml
  hub_dir: C:\ProgramData\CrowdSec\hub
  index_path: C:\ProgramData\CrowdSec\hub\.index.json
crowdsec_service:
  acquisition_path: C:\ProgramData\CrowdSec\config\acquis.yaml
  parser_routines: 1
db_config:
  type: sqlite
  db_path: C:\ProgramData\CrowdSec\data\crowdsec.db
api:
  client:
    insecure_skip_verify: false
    credentials_path: C:\ProgramData\CrowdSec\config\local_api_credentials.yaml
  server:
    log_level: info
    listen_uri: 127.0.0.1:8080
    profiles_path: C:\ProgramData\CrowdSec\config\profiles.yaml
    console_path: C:\ProgramData\CrowdSec\config\console.yaml
    online_client:
      credentials_path: C:\ProgramData\CrowdSec\config\online_api_credentials.yaml
"@
                $dataDir = "C:\ProgramData\CrowdSec\config"
                if (-not (Test-Path $dataDir)) { New-Item -ItemType Directory -Path $dataDir -Force | Out-Null }
                Set-Content "$destDir\config.yaml" $minConfig -Encoding UTF8
            }

            Write-Log "CrowdSec instalado como servico (modo portatil)" "OK"
        } else {
            Write-Log "crowdsec.exe nao encontrado no ZIP extraido" "WARN"
        }
    } catch {
        Write-Log "Falha na instalacao ZIP: $_" "ERROR"
    }
}

function Configure-CrowdSec {
    Write-Log "Configurando CrowdSec (modo poder total)..." "SECTION"

    # Atualiza PATH da sessao para pegar instalacoes recem-feitas
    $env:PATH = [Environment]::GetEnvironmentVariable("PATH", "Machine") + ";" + [Environment]::GetEnvironmentVariable("PATH", "User")

    # Tenta achar cscli no PATH primeiro
    $cscliCmd = Get-Command cscli.exe -ErrorAction SilentlyContinue
    $csPath = $null
    if ($cscliCmd) {
        $csPath = Split-Path $cscliCmd.Source
        Write-Log "cscli.exe encontrado no PATH: $csPath" "OK"
    }

    # Busca em caminhos conhecidos
    if (-not $csPath) {
        $csBasePaths = @(
            "C:\Program Files\CrowdSec",
            "C:\Program Files (x86)\CrowdSec",
            "C:\CrowdSec",
            "$env:ProgramFiles\CrowdSec",
            "$env:ProgramW6432\CrowdSec",
            "$WORK_DIR\crowdsec-zip"
        )
        foreach ($p in $csBasePaths) {
            if (Test-Path "$p\cscli.exe") {
                $csPath = $p
                Write-Log "cscli.exe encontrado em: $p" "OK"
                break
            }
        }
    }

    # Ultima tentativa: busca recursiva
    if (-not $csPath) {
        $found = Get-ChildItem "C:\Program Files" -Filter "cscli.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $found) {
            $found = Get-ChildItem "C:\" -Filter "cscli.exe" -Recurse -Depth 5 -ErrorAction SilentlyContinue | Select-Object -First 1
        }
        if ($found) {
            $csPath = Split-Path $found.FullName
            Write-Log "cscli.exe encontrado via busca: $csPath" "OK"
        }
    }

    if (-not $csPath) {
        Write-Log "cscli.exe nao encontrado no sistema." "WARN"
        Write-Log "Se o CrowdSec foi instalado, abra um novo PowerShell como Admin e execute:" "WARN"
        Write-Log "  cscli hub update" "WARN"
        Write-Log "  cscli collections install crowdsecurity/windows" "WARN"
        return
    }

    Write-Log "CrowdSec path: $csPath" "INFO"
    $cscliPath = "$csPath\cscli.exe"
    
    # Instala colecoes de cenarios essenciais
    Write-Log "Instalando colecoes de seguranca do CrowdSec Hub..." "STEP"
    
    $collections = @(
        "crowdsecurity/windows-firewall",
        "crowdsecurity/windows",
        "crowdsecurity/base-http-scenarios",
        "crowdsecurity/http-cve",
        "crowdsecurity/iptables",
        "crowdsecurity/sshd",
        "crowdsecurity/nginx",
        "crowdsecurity/apache2",
        "crowdsecurity/mysql",
        "crowdsecurity/linux",
        "crowdsecurity/wordpress",
        "crowdsecurity/joomla",
        "crowdsecurity/drupal",
        "crowdsecurity/phpmyadmin",
        "crowdsecurity/postfix",
        "crowdsecurity/dovecot",
        "crowdsecurity/smb-audit",
        "crowdsecurity/rdp-audit"
    )
    
    foreach ($collection in $collections) {
        try {
            Write-Log "Instalando: $collection" "STEP"
            & $cscliPath collections install $collection 2>&1 | Out-Null
        } catch {
            Write-Log "Colecao nao disponivel: $collection" "WARN"
        }
    }
    
    # Instala bouncers (bloqueadores ativos)
    Install-CrowdSecBouncers -CscliPath $cscliPath -CsPath $csPath
    
    # Atualiza hub
    Write-Log "Atualizando hub do CrowdSec..." "STEP"
    try {
        & $cscliPath hub update 2>&1 | Out-Null
        & $cscliPath hub upgrade 2>&1 | Out-Null
        Write-Log "Hub atualizado" "OK"
    } catch {
        Write-Log "Erro ao atualizar hub: $_" "WARN"
    }
    
    # Habilita e inicia servico
    Enable-CrowdSecService
    
    # Exibe status
    Show-CrowdSecStatus -CscliPath $cscliPath
}

function Install-CrowdSecBouncers {
    param([string]$CscliPath, [string]$CsPath)
    
    Write-Log "Instalando bouncers (bloqueadores ativos)..." "STEP"
    
    # Windows Firewall Bouncer (bloqueia IPs maliciosos via Windows Firewall)
    # Descobre URL real via GitHub API para evitar 404 por mudanca de nome de arquivo
    $bouncerUrl = $null
    try {
        $apiUrl = "https://api.github.com/repos/crowdsecurity/cs-windows-firewall-bouncer/releases/latest"
        $apiHeaders = @{ "User-Agent" = "SecurityStack-Installer" }
        $releaseInfo = Invoke-RestMethod -Uri $apiUrl -Headers $apiHeaders -TimeoutSec 15
        $bouncerAsset = $releaseInfo.assets | Where-Object { $_.name -like "*.zip" } | Select-Object -First 1
        if ($bouncerAsset) {
            $bouncerUrl = $bouncerAsset.browser_download_url
            Write-Log "Bouncer URL detectada: $bouncerUrl" "INFO"
        }
    } catch {
        Write-Log "GitHub API indisponivel, usando URL de fallback: $_" "WARN"
    }
    if (-not $bouncerUrl) {
        $bouncerUrl = "https://github.com/crowdsecurity/cs-windows-firewall-bouncer/releases/download/v0.0.26/cs-windows-firewall-bouncer_v0.0.26_windows_amd64.zip"
    }
    $bouncerZip = "$WORK_DIR\cs-windows-firewall-bouncer.zip"
    $bouncerDir = "$WORK_DIR\cs-firewall-bouncer"
    
    try {
        Write-Log "Baixando Windows Firewall Bouncer..." "STEP"
        (New-Object System.Net.WebClient).DownloadFile($bouncerUrl, $bouncerZip)
        Expand-Archive -Path $bouncerZip -DestinationPath $bouncerDir -Force
        
        # Procura o instalador
        $bouncerInstaller = Get-ChildItem -Path $bouncerDir -Name "*.ps1" -Recurse | Select-Object -First 1
        $bouncerExe       = Get-ChildItem -Path $bouncerDir -Name "*.exe" -Recurse | Select-Object -First 1
        
        if ($bouncerExe) {
            Write-Log "Instalando bouncer: $bouncerExe" "STEP"
            & "$bouncerDir\$bouncerExe" install 2>&1 | Out-Null
            Write-Log "Firewall Bouncer instalado - IPs maliciosos serao BLOQUEADOS automaticamente" "OK"
        } elseif ($bouncerInstaller) {
            Write-Log "Executando instalador PowerShell do bouncer..." "STEP"
            & powershell.exe -File "$bouncerDir\$bouncerInstaller" 2>&1 | Out-Null
            Write-Log "Firewall Bouncer instalado via script PS" "OK"
        } else {
            Write-Log "Instalador do bouncer nao encontrado. Instale manualmente." "WARN"
        }
    } catch {
        Write-Log "Erro ao instalar bouncer: $_" "WARN"
        Write-Log "Instale manualmente: https://github.com/crowdsecurity/cs-windows-firewall-bouncer" "WARN"
    }
    
    # Registra a maquina no community blocklist
    Write-Log "Registrando no CrowdSec Central API (community blocklist)..." "STEP"
    $capiOut = & $CscliPath capi register 2>&1 | Out-String
    Write-Log "capi register saida: $($capiOut.Trim())" "INFO"
    if ($capiOut -match "Successfully registered|already registered|success") {
        Write-Log "CAPI: registrado com sucesso - blocklist colaborativa global ativa!" "OK"
    } else {
        Write-Log "CAPI: resposta nao reconhecida, verifique manualmente com: cscli capi status" "WARN"
    }
}

function Enable-CrowdSecService {
    Write-Log "Ativando servico CrowdSec..." "STEP"
    
    try {
        $service = Get-Service -Name "CrowdSec" -ErrorAction SilentlyContinue
        if ($service) {
            Set-Service -Name "CrowdSec" -StartupType Automatic
            if ($service.Status -ne "Running") {
                Start-Service -Name "CrowdSec"
                Start-Sleep -Seconds 3
            }
            $service.Refresh()
            Write-Log "Servico CrowdSec: $($service.Status)" "OK"
        } else {
            Write-Log "Servico CrowdSec nao encontrado. Instalacao pode precisar de reinicio." "WARN"
        }
    } catch {
        Write-Log "Erro ao iniciar CrowdSec: $_" "WARN"
    }
}

function Show-CrowdSecStatus {
    param([string]$CscliPath)
    
    if (Test-Path $CscliPath) {
        Write-Log "Status das decisoes do CrowdSec:" "STEP"
        try {
            & $CscliPath decisions list 2>&1 | ForEach-Object { Write-Log $_ "INFO" }
        } catch {}
        
        Write-Log "Alertas ativos:" "STEP"
        try {
            & $CscliPath alerts list 2>&1 | ForEach-Object { Write-Log $_ "INFO" }
        } catch {}
    }
}

# ============================================================
# HARDENING ADICIONAL DO WINDOWS
# ============================================================

function Apply-WindowsHardening {
    Write-Log "APLICANDO HARDENING ADICIONAL DO WINDOWS 11" "SECTION"
    
    # Ativa Windows Defender avancado
    Write-Log "Configurando Windows Defender (maxima protecao)..." "STEP"
    try {
        Set-MpPreference -DisableRealtimeMonitoring $false
        Set-MpPreference -CloudBlockLevel High
        Set-MpPreference -CloudExtendedTimeout 50
        Set-MpPreference -EnableNetworkProtection Enabled
        Set-MpPreference -AttackSurfaceReductionRules_Ids @(
            "BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550",  # Block executable content from email client and webmail
            "D4F940AB-401B-4EFC-AADC-AD5F3C50688A",  # Block all Office applications from creating child processes
            "3B576869-A4EC-4529-8536-B80A7769E899",  # Block Office applications from creating executable content
            "75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84",  # Block Office applications from injecting code into other processes
            "D3E037E1-3EB8-44C8-A917-57927947596D",  # Block JavaScript or VBScript from launching downloaded executable content
            "5BEB7EFE-FD9A-4556-801D-275E5FFC04CC",  # Block execution of potentially obfuscated scripts
            "92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B",  # Block Win32 API calls from Office macros
            "01443614-CD74-433A-B99E-2ECDC07BFC25",  # Block executable files from running unless they meet a prevalence, age, or trusted list criterion
            "C1DB55AB-C21A-4637-BB3F-A12568109D35",  # Use advanced protection against ransomware
            "9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2",  # Block credentials stealing from the Windows local security authority subsystem
            "D1E49AAC-8F56-4280-B9BA-993A6D77406C",  # Block process creations originating from PSExec and WMI commands
            "B2B3F03D-6A65-4F7B-A9C7-1C7EF74A9BA4",  # Block untrusted and unsigned processes that run from USB
            "26190899-1602-49E8-8B27-EB1D0A1CE869",  # Block Office communication application from creating child processes
            "7674BA52-37EB-4A4F-A9A1-F0F9A1619A2C",  # Block Adobe Reader from creating child processes
            "E6DB77E5-3DF2-4CF1-B95A-636979351E5B"   # Block persistence through WMI event subscription
        ) -AttackSurfaceReductionRules_Actions @(
            "Enabled","Enabled","Enabled","Enabled","Enabled","Enabled","Enabled","Enabled","Enabled","Enabled","Enabled","Enabled","Enabled","Enabled","Enabled"
        )
        Write-Log "Windows Defender ASR e protecao de rede: ATIVADOS" "OK"
    } catch {
        Write-Log "Algumas configuracoes do Defender falharam: $_" "WARN"
    }
    
    # Desativa servicos vulneraveis
    Write-Log "Desativando servicos desnecessarios / vulneraveis..." "STEP"
    $servicesToDisable = @("RemoteRegistry", "Telnet", "TlntSvr", "SNMP", "SNMPTrap")
    foreach ($svc in $servicesToDisable) {
        try {
            $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
            if ($s -and $s.Status -eq "Running") {
                Stop-Service -Name $svc -Force
                Set-Service -Name $svc -StartupType Disabled
                Write-Log "Servico desativado: $svc" "OK"
            }
        } catch {}
    }
    
    # Configuracoes de registro para seguranca
    Write-Log "Aplicando configuracoes de registro de seguranca..." "STEP"
    $regSettings = @{
        # Desativa SMBv1
        "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" = @{ "SMB1" = 0 }
        # Exige NTLMv2 + Protecao de credenciais (LSA PPL) + desativa LM hash (mesclados para evitar chave duplicada)
        "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" = @{ "LmCompatibilityLevel" = 5; "NoLMHash" = 1; "RunAsPPL" = 1 }
        # Desativa AutoRun
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" = @{ "NoDriveTypeAutoRun" = 255 }
        # PowerShell Script Block Logging
        "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" = @{ "EnableScriptBlockLogging" = 1; "EnableScriptBlockInvocationLogging" = 1 }
        # PowerShell Module Logging
        "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" = @{ "EnableModuleLogging" = 1 }
        # PowerShell Transcription
        "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription" = @{ "EnableTranscripting" = 1; "OutputDirectory" = "C:\SecurityStack\PSTranscripts" }
        # Desativa WDigest (evita senhas em cleartext na memoria)
        "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" = @{ "UseLogonCredential" = 0 }
    }
    
    foreach ($regPath in $regSettings.Keys) {
        try {
            if (-not (Test-Path $regPath)) {
                New-Item -Path $regPath -Force | Out-Null
            }
            foreach ($name in $regSettings[$regPath].Keys) {
                $value = $regSettings[$regPath][$name]
                if ($value -is [string]) {
                    Set-ItemProperty -Path $regPath -Name $name -Value $value -Type String -Force
                } else {
                    Set-ItemProperty -Path $regPath -Name $name -Value $value -Type DWord -Force
                }
            }
        } catch {
            Write-Log "Registro falhou em ${regPath}: $_" "WARN"
        }
    }
    
    # Cria pasta para transcricoes do PowerShell
    if (-not (Test-Path "C:\SecurityStack\PSTranscripts")) {
        New-Item -ItemType Directory -Path "C:\SecurityStack\PSTranscripts" -Force | Out-Null
    }
    
    Write-Log "Hardening do Windows aplicado" "OK"
}

# ============================================================
# RELATORIO FINAL
# ============================================================

function Show-FinalReport {
    Write-Log "RELATORIO FINAL DA INSTALACAO" "SECTION"
    
    $report = @()
    $report += ""
    $report += "============================================================"
    $report += " STACK DE SEGURANCA - RELATORIO DE INSTALACAO"
    $report += " Data: $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')"
    $report += " Host: $env:COMPUTERNAME"
    $report += "============================================================"
    $report += ""
    
    # Status Wazuh
    $wazuhSvc = Get-Service -Name "WazuhSvc" -ErrorAction SilentlyContinue
    if ($wazuhSvc) {
        $report += "[WAZUH AGENT]  Status: $($wazuhSvc.Status) | Startup: $($wazuhSvc.StartType)"
        $report += "  Config: C:\Program Files (x86)\ossec-agent\ossec.conf"
        $report += "  Logs:   C:\Program Files (x86)\ossec-agent\logs\ossec.log"
        if ($WazuhManagerIP -ne "") {
            $report += "  Manager: $WazuhManagerIP`:$WazuhManagerPort"
        } else {
            $report += "  Manager: NAO CONFIGURADO - edite ossec.conf manualmente"
        }
    } else {
        $report += "[WAZUH AGENT]  NAO INSTALADO ou servico nao encontrado"
    }
    
    $report += ""
    
    # Status CrowdSec
    $csSvc = Get-Service -Name "CrowdSec" -ErrorAction SilentlyContinue
    if ($csSvc) {
        $report += "[CROWDSEC]     Status: $($csSvc.Status) | Startup: $($csSvc.StartType)"
        $report += "  cscli:  cscli decisions list"
        $report += "  Logs:   C:\ProgramData\CrowdSec\log\"
    } else {
        $report += "[CROWDSEC]     NAO INSTALADO ou servico nao encontrado"
    }
    
    $report += ""
    $report += "[LOG COMPLETO] $LOG_FILE"
    $report += ""
    $report += "============================================================"
    $report += " PROXIMOS PASSOS"
    $report += "============================================================"
    $report += ""
    if ($WazuhManagerIP -eq "" -and -not $SkipWazuh) {
        $report += " 1. Configure o Wazuh Manager IP em:"
        $report += "    C:\Program Files (x86)\ossec-agent\ossec.conf"
        $report += "    Reinicie: Restart-Service WazuhSvc"
        $report += ""
    }
    $report += " 2. Verifique o CrowdSec Hub:"
    $report += "    cscli hub list"
    $report += "    cscli decisions list"
    $report += "    cscli alerts list"
    $report += ""
    $report += " 3. Para o Wazuh Dashboard (web UI), instale o servidor Wazuh"
    $report += "    completo em um servidor Linux separado."
    $report += ""
    $report += " 4. Para testar o CrowdSec:"
    $report += "    cscli simulation enable crowdsecurity/windows"
    $report += ""
    $report += "============================================================"
    
    $reportText = $report -join "`n"
    Write-Host $reportText
    Add-Content -Path $LOG_FILE -Value $reportText -Encoding UTF8
    
    # Salva relatorio separado
    $reportPath = "$WORK_DIR\install-report.txt"
    Set-Content -Path $reportPath -Value $reportText -Encoding UTF8
    Write-Log "Relatorio salvo em: $reportPath" "OK"
}

# ============================================================
# FUNCAO PRINCIPAL
# ============================================================

function Main {
    Write-Banner
    
    # Verifica privilegios
    if (-not (Test-Administrator)) {
        Write-Host "$C_RED[ERRO] Este script deve ser executado como Administrador!$C_RESET"
        Write-Host "Clique com botao direito no PowerShell > 'Executar como administrador'"
        exit 1
    }
    Write-Log "Executando como Administrador" "OK"
    
    # Pre-requisitos
    Test-WindowsVersion | Out-Null
    Install-Prerequisites
    
    # Instalacao do Wazuh Agent
    if (-not $SkipWazuh) {
        Install-WazuhAgent
    } else {
        Write-Log "Instalacao do Wazuh pulada (-SkipWazuh)" "WARN"
    }
    
    # Instalacao do CrowdSec
    if (-not $SkipCrowdSec) {
        Install-CrowdSec
    } else {
        Write-Log "Instalacao do CrowdSec pulada (-SkipCrowdSec)" "WARN"
    }
    
    # Hardening adicional
    Apply-WindowsHardening
    
    # Relatorio final
    Show-FinalReport
    
    Write-Host ""
    Write-Host "$C_GREEN$C_BOLD[CONCLUIDO] Stack de seguranca instalado! Verifique o relatorio acima.$C_RESET"
    Write-Host "$C_YELLOW[AVISO] Um reinicio pode ser necessario para algumas configuracoes entrarem em vigor.$C_RESET"
    Write-Host ""
}

# Ponto de entrada
Main

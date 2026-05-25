# Stack de Segurança — Wazuh + CrowdSec no Windows 11

Dois programas rodando juntos para proteger a máquina:

- **Wazuh Agent** — monitora o que acontece dentro do sistema (arquivos, processos, logs, registro)
- **CrowdSec** — monitora a rede e bloqueia IPs maliciosos no firewall automaticamente

---

## Instalação

Abra o PowerShell como Administrador e rode na ordem:

```powershell
# 1. Libera execução de scripts nessa sessão
Set-ExecutionPolicy Bypass -Scope Process -Force

# 2. Instala tudo (Wazuh + CrowdSec + hardening do Windows)
# Substitua o IP pelo endereço do seu servidor Wazuh Manager
.\Install-SecurityStack.ps1 -WazuhManagerIP "192.168.1.100"

# 3. Instala o bouncer (componente que bloqueia IPs no firewall)
.\Install-CrowdSecBouncer.ps1
```

Se não tiver um servidor Wazuh Manager, pule o agente e instale só o CrowdSec:

```powershell
.\Install-SecurityStack.ps1 -SkipWazuh
.\Install-CrowdSecBouncer.ps1
```

---

## Verificar se está tudo funcionando

```powershell
Get-Service WazuhSvc, CrowdSec | Select Name, Status, StartType
```

Os dois devem aparecer como `Running` e `Automatic`.

---

## Comandos do dia a dia — CrowdSec

### Ver o que está sendo bloqueado agora
```powershell
cscli decisions list
```
Lista os IPs que o CrowdSec decidiu bloquear. Se aparecer `No active decisions`, está limpo — nenhum ataque detectado ainda.

### Ver alertas (ataques detectados)
```powershell
cscli alerts list
```
Mostra tentativas de ataque detectadas mesmo as que ainda não viraram bloqueio. Bom para ver o histórico.

### Ver o que está instalado no hub
```powershell
cscli hub list
```
Lista as coleções de cenários instaladas (brute force, CVEs HTTP, RDP, etc.) e se estão atualizadas.

### Atualizar as listas de ataques
```powershell
cscli hub update
cscli hub upgrade
```
Baixa as definições mais recentes de ataques do repositório do CrowdSec. Rode isso uma vez por semana ou quando quiser garantir que está na versão mais recente.

### Ver bouncers registrados (os bloqueadores)
```powershell
cscli bouncers list
```
Deve aparecer o `cs-firewall-bouncer`. Se não aparecer, o bouncer não está registrado e os IPs **não estão sendo bloqueados** no firewall, mesmo que o CrowdSec esteja detectando.

### Ver métricas gerais
```powershell
cscli metrics
```
Mostra quantos eventos foram processados, quantos parsers rodaram, quantos cenários dispararam. Útil para confirmar que o CrowdSec está ativo e processando logs.

---

## Comandos do dia a dia — Wazuh

O Wazuh Agent não tem interface de linha de comando no Windows. O monitoramento é feito no servidor (Wazuh Manager + Dashboard). Para verificar o agente local:

### Ver se o agente está conectado
```powershell
Get-Service WazuhSvc
```

### Ver os logs do agente
```powershell
Get-Content "C:\Program Files (x86)\ossec-agent\logs\ossec.log" -Tail 50
```
As últimas 50 linhas do log. Procure por `Connected to the server` para confirmar conexão com o Manager.

### Reiniciar o agente (após mudar config)
```powershell
Restart-Service WazuhSvc
```

### Arquivo de configuração do agente
```
C:\Program Files (x86)\ossec-agent\ossec.conf
```
Se precisar mudar o IP do Manager depois, edite o campo `<address>` nesse arquivo e reinicie o serviço.

---

## Testar se o bloqueio realmente funciona

```powershell
# Adiciona um IP fictício como bloqueado manualmente
cscli decisions add --ip 1.2.3.4 --duration 1h --reason "teste"

# Confirma que a regra apareceu no Windows Firewall
Get-NetFirewallRule -DisplayName "crowdsec*"

# Remove o IP de teste
cscli decisions delete --ip 1.2.3.4
```

Se `Get-NetFirewallRule` retornar uma regra com o IP `1.2.3.4`, o bouncer está funcionando corretamente.

---

## Onde ficam os arquivos

| O quê | Caminho |
|---|---|
| Config do Wazuh Agent | `C:\Program Files (x86)\ossec-agent\ossec.conf` |
| Logs do Wazuh Agent | `C:\Program Files (x86)\ossec-agent\logs\ossec.log` |
| Logs do CrowdSec | `C:\ProgramData\CrowdSec\log\` |
| Log da instalação | `C:\SecurityStack\install.log` |
| Relatório da instalação | `C:\SecurityStack\install-report.txt` |
| Transcrições do PowerShell | `C:\SecurityStack\PSTranscripts\` |

---

## O que foi configurado automaticamente

**Wazuh Agent:**
- Monitora em tempo real: `System32`, drivers, `Program Files`, registro do Windows
- Captura 15 canais de log: Security, PowerShell, Sysmon, WMI, Defender, Firewall, RDP, DNS e outros
- Auditoria do Windows no máximo (logon, criação de processos, acesso a arquivos, mudanças de política)
- Sysmon instalado com detecção de LSASS dump, DLLs não assinadas e conexões suspeitas

**CrowdSec:**
- 13+ coleções instaladas: brute force HTTP, CVEs, RDP, SMB, WordPress, Nginx, Apache e outros
- Registrado na blocklist colaborativa global (CAPI) — recebe IPs bloqueados por toda a comunidade
- Bouncer integrado ao Windows Firewall — bloqueio automático sem intervenção manual

**Hardening do Windows:**
- SMBv1 desativado
- NTLMv2 obrigatório (sem LM hash)
- WDigest desativado (impede senhas em texto claro na memória)
- LSA em modo protegido (`RunAsPPL`)
- AutoRun desativado
- PowerShell Script Block Logging ativado
- Attack Surface Reduction do Defender: 15 regras ativas
- Logs de segurança aumentados para 512 MB

---

## Próximos passos recomendados

**Para o Wazuh funcionar completamente** você precisa de um servidor Wazuh Manager rodando (Linux). O agente instalado aqui já está pronto para se conectar — só precisa do servidor do outro lado. A documentação oficial está em `https://documentation.wazuh.com`.

**Para o CrowdSec**, o que está instalado já é suficiente para proteção standalone. Opcionalmente você pode criar uma conta em `https://app.crowdsec.net` para ter um painel web com visualização dos bloqueios e compartilhamento de inteligência com a comunidade.
# soc-opensourcer

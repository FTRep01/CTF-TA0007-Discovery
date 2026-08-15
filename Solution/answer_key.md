# Gabarito

| # | Pergunta | Resposta |
|---|---|---|
| 1 | Comando de usuário | `whoami` e `id` |
| 2 | Comando de SO | `TA0007{cat_/etc/os-release}` (também `uname -a`) |
| 3 | Contas locais | `TA0007{T1087_001}` — leitura de `/etc/passwd` + `getent passwd \| grep -E "/bin/bash$\|/bin/sh$"` |
| 4 | Processos | `ps aux` |
| 5 | Ping sweep | `TA0007{10.10.20.0-24/3}` — 3 hosts vivos: `.5`, `.11`, `.40` |
| 6 | Varredura de portas | `TA0007{/dev/tcp}` — redirecionamento de I/O do Bash (`echo > /dev/tcp/IP/PORTA`), técnica *living-off-the-land* que dispensa `nmap` |
| 7 | Hosts descobertos | `finance-db01.vulnmarket.local` (10.10.20.5, porta 3306 aberta) e `hr-fileserver.vulnmarket.local` (10.10.20.11, portas 445/3389 abertas) |
| 8 | Technique ID varredura de portas | `TA0007{T1046}` |
| 9 | Technique ID ping sweep | `TA0007{T1018}` |
| 10 | Análise crítica | Ver seção abaixo |

## Por que isso importa mesmo sem exfiltração ainda

Descoberta é a fase onde o atacante decide **para onde ir depois**. Neste incidente,
ele já sabe: (a) que existe um servidor de banco de dados financeiro acessível a
partir da DMZ — o que por si só é uma falha grave de segmentação de rede — e (b) que
existe um file server de RH com SMB e RDP expostos, um alvo típico para movimento
lateral (T1021) e posterior exfiltração de dados de folha de pagamento/RH. Bloquear
aqui é significativamente mais barato do que remediar depois do movimento lateral —
por isso Discovery costuma ser tratado como "última janela de detecção barata" antes
do incidente escalar de severidade.

## Mapeamento completo MITRE ATT&CK

| Técnica | ID |
|---|---|
| System Information Discovery | T1082 |
| System Network Configuration Discovery | T1016 |
| Process Discovery | T1057 |
| File and Directory Discovery | T1083 |
| Account Discovery: Local Account | T1087.001 |
| Remote System Discovery | T1018 |
| Network Service Discovery | T1046 |

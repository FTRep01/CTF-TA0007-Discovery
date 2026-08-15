# Walkthrough

## 1. Reconstruindo o reconhecimento local

`commands.log` já vem timestampado e ordenado — basta ler sequencialmente. O padrão
segue quase um "checklist" clássico de pós-exploração em Linux:

```
whoami / id            -> quem eu sou
uname -a / os-release   -> em que SO eu estou
ip a / arp -a / hosts   -> onde eu estou na rede (T1016)
netstat -tulpn / ps aux -> o que está rodando aqui (T1057)
/etc/passwd + getent    -> quem mais existe nessa máquina (T1087.001)
find ... -perm -4000    -> existe caminho de escalonamento de privilégio? (SUID)
cat database.php        -> existem credenciais reaproveitáveis aqui?
```

Esse é exatamente o roteiro que se espera treinar para reconhecer em qualquer
incidente real — **não é sobre decorar comandos, é sobre reconhecer o objetivo por
trás de cada categoria de comando.**

## 2. Identificando o ping sweep

```bash
grep "ping -c1" commands.log
```

O laço `for i in $(seq 1 254); do ping -c1 -W1 10.10.20.$i ...` é uma varredura de
disponibilidade de host clássica, escrita em Bash puro (sem depender de `nmap -sn`).
No pcap, isso aparece como uma sequência de `ICMP Echo Request` para `10.10.20.1`
até `10.10.20.254`, com `ICMP Echo Reply` apenas dos hosts vivos:

```
ip.addr == 198.51.100.20 && icmp.type == 8
```

## 3. Identificando a varredura de portas

A ausência de `nmap` no host não impediu o atacante — o Bash tem um recurso pouco
conhecido por defensores júnior: pseudo-dispositivos `/dev/tcp/HOST/PORTA`, que
permitem abrir uma conexão TCP sem nenhum binário externo. Isso é uma técnica
*living-off-the-land* documentada no GTFOBins.

No pcap, o padrão fica visível como múltiplos `SYN` do host comprometido para os
mesmos 6 destinos, em portas fixas (`22, 80, 443, 445, 3306, 3389`) — uma varredura
"burra" mas eficaz. Filtro sugerido no Wireshark:

```
ip.src == 198.51.100.20 && ip.dst >= 10.10.20.0 && ip.dst <= 10.10.20.255 && tcp.flags.syn == 1 && tcp.flags.ack == 0
```

Depois, use `Statistics > Conversations` para ver rapidamente quais pares
IP:porta tiveram resposta `SYN-ACK` (porta aberta) vs `RST-ACK` (porta fechada).

## 4. Correlacionando hosts com nomes

As chamadas `nslookup` no `commands.log` mostram que o atacante resolveu os IPs
"vivos" para nomes DNS internos — sinal de que ele está priorizando alvos por
função de negócio (`finance-db01`, `hr-fileserver`), não escaneando aleatoriamente.
Isso é um indicador de atacante com objetivo definido, não apenas curiosidade.

## 5. Escrevendo o relatório de impacto

**O que foi descoberto:**
- Configuração interna do host comprometido (usuário, processos, contas locais,
  possível arquivo de configuração com credenciais de banco).
- Existência e alcance de rede de ao menos 2 sistemas internos sensíveis
  (banco de dados financeiro e file server de RH) a partir da DMZ.

**Por que isso é grave:**
- Confirma falha de **segmentação de rede** (DMZ → rede corporativa interna sem
  controle) — esse é frequentemente o achado mais caro de um pentest/incidente,
  porque não se corrige só removendo uma vulnerabilidade de aplicação.
- Portas de gerenciamento (RDP, SMB) expostas para um segmento comprometido são
  candidatas imediatas a movimento lateral (T1021) e/ou uso de credenciais
  reaproveitadas (T1078) se o atacante já tiver coletado alguma senha.

**Recomendações:**
- Segmentação/microsegmentação: DMZ não deveria alcançar `10.10.20.0/24` em
  hipótese alguma, exceto portas explicitamente necessárias.
- Alertas para varredura interna: qualquer host da DMZ gerando múltiplas conexões
  TCP para portas distintas em vários IPs internos em segundos é, por definição,
  anômalo e deveria disparar alerta automático (ver `detection_rules.md`).
- Rotação de credenciais expostas em `database.php` e migração para gerenciador de
  segredos.

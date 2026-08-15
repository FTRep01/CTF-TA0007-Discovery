# Briefing do Incidente — Fase 2

**Empresa:** VulnMarket
**Ativo comprometido:** `shop-web01` (`198.51.100.20`) — mesmo servidor do incidente
de Initial Access (`SQLi-WebShell-CTF`)
**Janela investigada:** 2026-08-10, `03:20 UTC` a `03:30 UTC`
**Origem do alerta:** Firewall interno bloqueando/logando tráfego incomum
da DMZ (`198.51.100.0/24`) para a rede corporativa interna (`10.10.20.0/24`)

## Contexto

Na fase anterior, o atacante (`203.0.113.55`) obteve acesso via SQL Injection e
enviou uma web shell (`wp_cache_x92f.php`) para `shop-web01`. O time de resposta
a incidentes retomou a investigação e percebeu que, minutos depois do upload, o
mesmo IP começou a enviar comandos de reconhecimento através da web shell — e,
logo em seguida, o firewall interno registrou dezenas de tentativas de conexão
saindo do próprio `shop-web01` (não do IP externo do atacante) em direção a hosts
internos.

Isso é um padrão clássico: o atacante usa o **host comprometido como pivô**,
"emprestando" a posição de rede dele para enxergar segmentos que, de fora, estariam
inacessíveis.

## Sua missão

1. Reconstrua **o que o atacante aprendeu** sobre o próprio servidor comprometido
   (usuário, processos, arquivos, config de rede).
2. Identifique **quais hosts e serviços internos** foram descobertos.
3. Determine **qual técnica** foi usada para escanear portas sem depender de uma
   ferramenta como `nmap` instalada.
4. Preencha o IOC report e escreva um resumo de impacto: por que isso é grave mesmo
   sem ter havido exfiltração ainda?

# Perguntas Guiadas

Formato das flags: `TA0007{valor}`.

### 1. Reconhecimento local — usuário
Qual comando revelou o usuário/contexto sob o qual o webshell está rodando?
> Responda em texto livre.

### 2. Reconhecimento local — SO
Qual comando revelou a versão do sistema operacional do servidor comprometido?
> `TA0007{comando}`

### 3. Descoberta de contas locais
Qual arquivo o atacante leu para enumerar contas locais do sistema, e qual comando
filtrou apenas as contas com shell interativo?
> `TA0007{T1087_001}` (technique ID)

### 4. Descoberta de processos
Qual comando foi usado para listar processos em execução no servidor?
> Responda em texto livre.

### 5. Varredura de hosts internos (ping sweep)
Qual sub-rede interna foi varrida via ICMP, e quantos hosts responderam como "vivos"?
> `TA0007{subrede/qtd_hosts}` (ex: `10.10.20.0-24/3`)

### 6. Varredura de portas sem ferramenta dedicada
O atacante não tinha `nmap` disponível no servidor comprometido. Qual mecanismo nativo
do Bash foi usado para checar portas abertas remotamente?
> `TA0007{mecanismo}`

### 7. Hosts internos descobertos
Quais os **nomes DNS** dos dois hosts internos identificados com portas potencialmente
sensíveis abertas (banco de dados e compartilhamento de arquivos)?
> Responda em texto livre.

### 8. Technique ID da varredura de portas
Qual o Technique ID do MITRE ATT&CK correspondente à varredura de portas/serviços
realizada?
> `TA0007{T-numero}`

### 9. Technique ID da varredura de hosts
Qual o Technique ID correspondente à descoberta de sistemas remotos (ping sweep)?
> `TA0007{T-numero}`

### 10. Análise crítica
Por que esse comportamento é significativo mesmo que **nenhum dado tenha sido
exfiltrado ainda** nesta fase? O que ele indica sobre os próximos passos prováveis
do atacante (pense na cadeia de ataque completa)?

# TA0007-Discovery-CTF — Blue Team / DFIR Practice

CTF autoral de análise forense/DFIR focado na tática **TA0007 - Discovery** do
MITRE ATT&CK. Construído como prática pessoal para entrevistas de Blue Team,
simulando a continuação de um incidente real de comprometimento web.

## Cenário

Este desafio é a **fase 2** de um incidente na empresa fictícia VulnMarket.
Na fase anterior, um atacante explorou uma falha de SQL Injection para obter
acesso inicial e enviou uma web shell para o servidor `shop-web01`. Neste
CTF, o mesmo atacante usa esse acesso para mapear o ambiente: informações do
sistema, contas locais, processos em execução e, principalmente, para
descobrir e escanear hosts na rede interna a partir do servidor comprometido.

Todas as evidências (logs e captura de tráfego) são **sintéticas**, criadas
exclusivamente para fins educacionais. Nenhum script de ataque funcional está
incluído — apenas os artefatos que um analista usaria para detectar o
comportamento.

## Técnicas mapeadas (MITRE ATT&CK)

| Técnica | ID |
|---|---|
| System Information Discovery | T1082 |
| System Network Configuration Discovery | T1016 |
| Process Discovery | T1057 |
| File and Directory Discovery | T1083 |
| Account Discovery: Local Account | T1087.001 |
| Remote System Discovery | T1018 |
| Network Service Discovery | T1046 |

## Estrutura do repositório

```
TA0007-Discovery-CTF/
├── Challenge/
│   ├── scenario.md         # Briefing do incidente
│   └── questions.md         # Perguntas guiadas / flags
├── Evidence/
│   ├── commands.log          # Comandos executados via web shell
│   ├── internal_scan.pcap    # Tráfego de reconhecimento interno
│   └── generate_pcap.py      # Script usado para gerar o pcap
├── IOC/
│   └── ioc_template.md      # Template de relatório de indicadores
└── Solution/
    ├── answer_key.md         # Gabarito
    ├── walkthrough.md        # Resolução passo a passo
    └── detection_rules.md    # Regras Sigma e Suricata
```

## Como resolver

1. Leia `Challenge/scenario.md` para o contexto do incidente.
2. Investigue `Evidence/commands.log` e `Evidence/internal_scan.pcap`
   (Wireshark ou tshark).
3. Responda `Challenge/questions.md`, preenchendo `IOC/ioc_template.md`
   conforme avança.
4. Compare com `Solution/` apenas ao final.

## Habilidades praticadas

- Leitura e correlação de logs de aplicação (comandos executados via web
  shell)
- Análise de tráfego de rede para identificar ping sweep e varredura de
  portas
- Reconhecimento de técnicas *living-off-the-land* (uso de `/dev/tcp` do
  Bash como scanner improvisado)
- Mapeamento de evidências para técnicas do MITRE ATT&CK
- Escrita de regras de detecção (Sigma e Suricata)
- Análise crítica de impacto e recomendações de remediação

## Ferramentas usadas para gerar as evidências

O pcap foi gerado com Python e a biblioteca Scapy — o script
`generate_pcap.py` está incluído na pasta `Evidence/` para total
transparência e reprodutibilidade.

---
*Conteúdo fictício, criado exclusivamente para fins educacionais e de
prática de Blue Team.*

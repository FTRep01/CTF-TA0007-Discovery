# Discovery-Post-Exploitation-CTF — TA0007 (Discovery)

CTF de análise forense/DFIR focado na tática **TA0007 - Discovery** do MITRE ATT&CK.
Este desafio é a **continuação direta** do incidente do repositório
[`SQLi-WebShell-CTF`](../SQLi-WebShell-CTF) (TA0001 - Initial Access): o mesmo atacante,
já com uma web shell ativa no servidor `shop-web01`, passa a usar o acesso para mapear
o ambiente interno da VulnMarket antes de se mover lateralmente.

## Cenário

Continuação do incidente de `2026-08-10`. Após o upload da web shell
(`wp_cache_x92f.php`), o time de SOC observa, a partir de `03:20 UTC`, uma sequência
de requisições `?cmd=` incomuns ao mesmo arquivo, seguidas de tráfego de rede saindo
do servidor web em direção à rede interna (`10.10.20.0/24`) — segmento onde ficam
servidores de banco de dados e arquivos que **não deveriam ser alcançáveis a partir da
DMZ**.

## Técnicas mapeadas (MITRE ATT&CK)

| Tática | Técnica | ID |
|---|---|---|
| TA0007 - Discovery | System Information Discovery | T1082 |
| TA0007 - Discovery | System Network Configuration Discovery | T1016 |
| TA0007 - Discovery | Process Discovery | T1057 |
| TA0007 - Discovery | File and Directory Discovery | T1083 |
| TA0007 - Discovery | Account Discovery: Local Account | T1087.001 |
| TA0007 - Discovery | Remote System Discovery | T1018 |
| TA0007 - Discovery | Network Service Discovery | T1046 |

## Estrutura do repositório

```
TA0007-Discovery-CTF/
├── Challenge/
│   ├── scenario.md         # Briefing do incidente (fase 2)
│   └── questions.md         # Perguntas guiadas / flags
├── Evidence/
│   ├── commands.log          # Comandos executados via web shell (parseados do log da app)
│   ├── internal_scan.pcap    # Tráfego do servidor comprometido para a rede interna
│   └── generate_pcap.py      # Script de geração do pcap (transparência/reprodutibilidade)
├── IOC/
│   └── ioc_template.md      # Template em branco
└── Solution/
    ├── answer_key.md         # Gabarito
    ├── walkthrough.md        # Resolução passo a passo
    └── detection_rules.md    # Regras Sigma/Suricata para detectar esse comportamento
```

## Como usar

1. Leia `Challenge/scenario.md`.
2. Analise `Evidence/commands.log` e `Evidence/internal_scan.pcap` (Wireshark/tshark).
3. Responda `Challenge/questions.md` e preencha `IOC/ioc_template.md`.
4. Compare com `Solution/`.

## Nota ética

Todas as evidências são **sintéticas**. Os comandos de reconhecimento usados (ex.:
`/dev/tcp` do bash para varredura de porta) são técnicas *living-off-the-land*
amplamente documentadas publicamente (GTFOBins, MITRE ATT&CK) e servidas aqui apenas
como texto de log — nenhum script de ataque funcional está incluso.

# Regras de Detecção

## Sigma — varredura de porta interna originada de host da DMZ

```yaml
title: Possível varredura de portas interna a partir de host da DMZ
id: 3c7d9a10-22bb-4f31-9a4e-example0003
status: experimental
description: Detecta um único host de DMZ estabelecendo conexões TCP para múltiplas portas em múltiplos hosts internos em curto intervalo — padrão de Network Service Discovery.
references:
    - incident VulnMarket 2026-08-10 (Fase 2 - Discovery)
logsource:
    category: firewall
detection:
    selection:
        src_zone: 'dmz'
        dst_zone: 'internal'
        action: 'allowed'
    timeframe: 2m
    condition: selection | count(dst_ip) by src_ip > 2 and count(dst_port) by src_ip > 4
falsepositives:
    - Scanners de vulnerabilidade autorizados (deveriam estar em allowlist)
level: high
tags:
    - attack.discovery
    - attack.t1046
```

## Sigma — ping sweep saindo de host de aplicação web

```yaml
title: Possível ping sweep originado de servidor web
id: 3c7d9a10-22bb-4f31-9a4e-example0004
status: experimental
description: Servidores web tipicamente não iniciam ICMP echo request em massa contra sub-redes internas.
logsource:
    category: firewall
detection:
    selection:
        src_zone: 'dmz'
        protocol: 'icmp'
        icmp_type: 8
    timeframe: 1m
    condition: selection | count(dst_ip) by src_ip > 20
falsepositives:
    - Ferramentas de monitoramento de disponibilidade legítimas
level: medium
tags:
    - attack.discovery
    - attack.t1018
```

## Sigma — uso de /dev/tcp em comando de shell/web shell

```yaml
title: Uso suspeito de /dev/tcp (bash network redirection)
id: 3c7d9a10-22bb-4f31-9a4e-example0005
status: experimental
description: /dev/tcp é usado quase exclusivamente por atacantes ou scripts de reconhecimento; raramente por operação legítima.
logsource:
    category: process_creation
    product: linux
detection:
    selection:
        CommandLine|contains: '/dev/tcp/'
    condition: selection
falsepositives:
    - Scripts internos de healthcheck escritos em bash puro (raro; deveria estar documentado)
level: high
tags:
    - attack.discovery
    - attack.t1046
```

## Suricata — varredura de porta

```
alert tcp $HOME_NET any -> $HOME_NET any (msg:"POSSIBLE INTERNAL PORT SCAN FROM DMZ HOST"; \
  flow:stateless; flags:S; threshold:type both, track by_src, count 15, seconds 30; \
  classtype:attempted-recon; sid:9000003; rev:1;)

alert icmp $HOME_NET any -> $HOME_NET any (msg:"POSSIBLE INTERNAL PING SWEEP"; \
  itype:8; threshold:type both, track by_src, count 20, seconds 30; \
  classtype:attempted-recon; sid:9000004; rev:1;)
```

## Hardening recomendado

- Segmentação de rede real entre DMZ e rede interna (não apenas VLAN lógica —
  regras de firewall explícitas por porta/serviço, default-deny).
- Logging de firewall com retenção suficiente para reconstrução de timeline
  (esse CTF só foi possível reconstruir porque havia log de conexões negadas
  *e* permitidas).
- EDR/HIDS no servidor web capaz de alertar em execução de `find -perm -4000`,
  `/dev/tcp`, `getent passwd` a partir do processo do servidor web (ex.:
  `httpd`/`php-fpm` gerando processo filho de shell é, por si só, um forte
  indicador de comprometimento).

"""
generate_pcap.py
-----------------
Gera 'internal_scan.pcap' com trafego SINTETICO representando o servidor
comprometido (198.51.100.20) fazendo reconhecimento de rede interna
(ping sweep + varredura de porta via /dev/tcp) contra 10.10.20.0/24.

Nao contem nenhum exploit ou ferramenta de ataque real, apenas pacotes
TCP/ICMP representando o PADRAO de trafego para fins de treino de leitura
de pcap.

Requisitos: pip install scapy
"""
from scapy.all import IP, TCP, ICMP, wrpcap
import random

COMPROMISED_HOST = "198.51.100.20"
INTERNAL_SUBNET = "10.10.20."
ALIVE_HOSTS = [5, 11, 40]
CLOSED_SAMPLE_HOSTS = [3, 7, 22, 50, 77, 120]  # hosts que nao respondem (ilustrativo)
PORTS_SCANNED = [22, 80, 443, 445, 3306, 3389]
OPEN_PORTS = {5: [22, 3306], 11: [445, 3389], 40: [22, 445]}

packets = []
t = 1754796180.0  # ~ 2026-08-10 03:23:00 UTC (ilustrativo)
sport = 50000

# 1) Ping sweep (ICMP echo request/reply) — T1018
for host_id in ALIVE_HOSTS + CLOSED_SAMPLE_HOSTS:
    dst = f"{INTERNAL_SUBNET}{host_id}"
    req = IP(src=COMPROMISED_HOST, dst=dst) / ICMP(type=8, id=random.randint(1, 65000), seq=1)
    req.time = t
    packets.append(req)
    if host_id in ALIVE_HOSTS:
        reply = IP(src=dst, dst=COMPROMISED_HOST) / ICMP(type=0, id=req[ICMP].id, seq=1)
        reply.time = t + 0.01
        packets.append(reply)
    t += 0.3

t += 30  # avanca pro inicio da varredura de porta

# 2) Varredura de porta (TCP SYN "connect scan" via /dev/tcp) — T1046
for host_id in ALIVE_HOSTS:
    dst = f"{INTERNAL_SUBNET}{host_id}"
    for port in PORTS_SCANNED:
        sport += 1
        isn = random.randint(1000, 90000)
        syn = IP(src=COMPROMISED_HOST, dst=dst) / TCP(sport=sport, dport=port, flags="S", seq=isn)
        syn.time = t
        packets.append(syn)

        if port in OPEN_PORTS.get(host_id, []):
            isn_s = random.randint(1000, 90000)
            synack = IP(src=dst, dst=COMPROMISED_HOST) / TCP(sport=port, dport=sport, flags="SA", seq=isn_s, ack=isn + 1)
            synack.time = t + 0.02
            packets.append(synack)
            rst = IP(src=COMPROMISED_HOST, dst=dst) / TCP(sport=sport, dport=port, flags="R", seq=isn + 1, ack=isn_s + 1)
            rst.time = t + 0.04
            packets.append(rst)
        else:
            rst = IP(src=dst, dst=COMPROMISED_HOST) / TCP(sport=port, dport=sport, flags="RA", seq=0, ack=isn + 1)
            rst.time = t + 0.02
            packets.append(rst)

        t += 0.15

wrpcap("internal_scan.pcap", packets)
print(f"Gerado internal_scan.pcap com {len(packets)} pacotes")

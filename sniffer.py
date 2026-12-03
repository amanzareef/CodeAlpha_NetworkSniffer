from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw

packet_count = 0

def process_packet(packet):
    global packet_count
    if IP not in packet:
        return

    packet_count += 1
    src = packet[IP].src
    dst = packet[IP].dst

    if TCP in packet:
        proto = "TCP"
        info = f"Port {packet[TCP].sport} -> {packet[TCP].dport}"
    elif UDP in packet:
        proto = "UDP"
        info = f"Port {packet[UDP].sport} -> {packet[UDP].dport}"
    elif ICMP in packet:
        proto = "ICMP"
        info = "Ping packet"
    else:
        proto = "Other"
        info = ""

    print(f"\n[{packet_count}] {proto} | {src} -> {dst} | {info}")

    if Raw in packet:
        payload = bytes(packet[Raw].load)[:50]
        print(f"    Payload: {payload}")

print("Sniffer started... Rokne ke liye Ctrl + C dabao")
sniff(prn=process_packet, count=20)
print("\nDone. Total IP packets captured:", packet_count)

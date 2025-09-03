from scapy.all import sniff, IP, DNS, DNSQR

PHONE_IP = "1"  # IP de ton téléphone

def monitor(pkt):
    if IP in pkt:
        if pkt[IP].src == PHONE_IP or pkt[IP].dst == PHONE_IP:
            if pkt.haslayer(DNS) and pkt.getlayer(DNS).qd:
                print(f"Requête DNS: {pkt[DNSQR].qname.decode()}")
            else:
                print(f"{pkt[IP].src} -> {pkt[IP].dst}")

sniff(iface="", prn=monitor, store=0)


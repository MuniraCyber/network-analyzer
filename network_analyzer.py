from scapy.all import sniff, IP, TCP, UDP
from collections import defaultdict
import datetime
import socket

connection_count = defaultdict(int)
failed_attempts = defaultdict(int)

def analyze_packet(packet):
    """Analyze each captured packet."""
    if IP in packet:
        src = packet[IP].src
        dst = packet[IP].dst
        time = datetime.datetime.now().strftime("%H:%M:%S")
        proto = "TCP" if TCP in packet else "UDP" if UDP in packet else "Other"
        print(f"[{time}] {src} → {dst} | {proto}")
        
    
        connection_count[src] += 1
        if connection_count[src] == 6:
         print(f"  ⚠️  {src} — HIGH TRAFFIC DETECTED!")
if __name__ == "__main__":
    print("Starting Network Analyzer...")
    print("Press Ctrl+C to stop\n")
    sniff(prn=analyze_packet, count=50, timeout=30)
    

    print("NETWORK REPORT")
   
    for ip, count in connection_count.items():
     level = "SUSPICIOUS" if count > 10 else "Normal"
    try:
        hostname = socket.gethostbyaddr(ip)[0]
    except:
        hostname = "Unknown"
    print(f"{ip} ({hostname}): {count} packets | {level}")

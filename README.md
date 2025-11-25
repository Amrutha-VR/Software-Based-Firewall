A lightweight Python firewall that filters network traffic in real time using NFQUEUE and Scapy. It supports dynamic rule reloading, per-IP rate limiting, protocol detection, simple content inspection, and basic TCP connection tracking.
Features:-
  1. Real-time packet filtering through NFQUEUE
  2. Dynamic rule loading from rules.json
  3. IP and port blocking
  4. Whitelisting support
  5.Per-IP rate limiting with token buckets
  6. Basic HTTP, DNS, SSH, and TLS detection
  7. Simple content inspection for HTTP payloads
  8. Lightweight TCP connection tracking
  9. Automatic cleanup of old connections
  10. Live statistics printed periodically
  11. Multi-threaded design for rule watching, logging, and connection cleanup

Requirements:-
  1. Python 3
  2. scapy
  3. netfilterqueue
  4. Root privileges to attach to NFQUEUE
  5. Linux with iptables or nftables

How It Works:-
  1. Incoming packets are redirected to NFQUEUE.
  2. The Python script receives packets and parses them using Scapy.
  3. Firewall logic decides to accept or drop packets based on:
  4. Allowed IPs
  5. Blocked IPs
  6. Blocked ports
  7. Rate limits
  8. Protocol detection
  9. Simple payload inspection
  10. Packets are accepted or dropped accordingly.
  11. Rule changes in rules.json are automatically detected.
      
Rules.json
  {
  "blocked_ips": ["1.2.3.4"],
  "allowed_ips": ["5.6.7.8"],
  "blocked_ports": [22, 4444],
  "ratelimit_per_ip_per_sec": 20,
  "conn_timeout": 10
}

Running the firewall..
  sudo python3 firewall.py 
  
Project Structure 
  firewall.py        # Main firewall script
  rules.json         # Dynamic rule configuration 


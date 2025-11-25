#!/usr/bin/env python3
import json, time, threading, os
from netfilterqueue import NetfilterQueue
from scapy.all import IP, TCP, UDP, Raw
from collections import defaultdict, deque

RULES_FILE = "rules.json"

# ----------------------------
# Utilities & Globals
# ----------------------------
lock = threading.Lock()

# dynamic rule sets (reloaded)
rules = {
    "blocked_ips": set(),
    "allowed_ips": set(),
    "blocked_ports": set(),
    "ratelimit_per_ip_per_sec": 20,
    "conn_timeout": 10
}


# Packet counters and logs
counters = defaultdict(int)   # e.g., counters['accepted'], counters['dropped_rate_limit']
start_time = time.time()

# Rate limiter token buckets per source IP
class TokenBucket:
    def __init__(self, rate, capacity=None):
        self.rate = rate
        self.capacity = rate if capacity is None else capacity
        self.tokens = self.capacity
        self.last = time.time()
    def consume(self, tokens=1):
        now = time.time()
        elapsed = now - self.last
        self.last = now
        self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
        if self.tokens >= tokens:
            self.tokens -= tokens
            return True
        return False

rate_buckets = defaultdict(lambda: TokenBucket(rules["ratelimit_per_ip_per_sec"]))

# Connection tracking - very simple TCP state table
# keys: (src_ip, src_port, dst_ip, dst_port)
# value: {"last_seen": ts, "state": "SYN_SENT"/"ESTABLISHED"/"CLOSED", ...}
conn_table = {}

# ----------------------------
# Rules hot-reload
# ----------------------------
def load_rules():
    global rules, rate_buckets
    try:
        with open(RULES_FILE, "r") as f:
            j = json.load(f)
    except Exception as e:
        print(f"[rules] Failed to load {RULES_FILE}: {e}")
        return
    with lock:
        rules["blocked_ips"] = set(j.get("blocked_ips", []))
        rules["allowed_ips"] = set(j.get("allowed_ips", []))
        rules["blocked_ports"] = set(j.get("blocked_ports", []))
        rules["ratelimit_per_ip_per_sec"] = j.get("ratelimit_per_ip_per_sec", rules["ratelimit_per_ip_per_sec"])
        rules["conn_timeout"] = j.get("conn_timeout", rules["conn_timeout"])
        # rebuild rate_buckets template rate
        rate_buckets = defaultdict(lambda: TokenBucket(rules["ratelimit_per_ip_per_sec"]))
        print(f"[rules] Reloaded rules: {j}")

def watch_rules_file():
    last_mtime = 0
    while True:
        try:
            m = os.path.getmtime(RULES_FILE)
            if m != last_mtime:
                last_mtime = m
                load_rules()
        except FileNotFoundError:
            pass
        time.sleep(1)
def conn_key(pkt):
    return (pkt.src, pkt.sport, pkt.dst, pkt.dport)

def update_conn_state(pkt):
    # Only for TCP
    key = conn_key(pkt)
    now = time.time()
    entry = conn_table.get(key)
    flags = pkt.flags if hasattr(pkt, "flags") else None
    if entry is None:
        # new entry, note SYN or else
        conn_table[key] = {"last_seen": now, "state": "NEW", "flags": str(flags)}
    else:
        entry["last_seen"] = now
        entry["flags"] = str(flags)
        # simplistic state progression
        if "S" in str(flags) and "A" in str(flags):
            entry["state"] = "SYN-ACK"
        if "F" in str(flags):
            entry["state"] = "FIN"
        if "R" in str(flags):
            entry["state"] = "RST"
def cleanup_conn_table():
    while True:
        now = time.time()
        to_delete = []
        with lock:
            timeout = rules.get("conn_timeout", 300)
            for k,v in conn_table.items():
                if now - v["last_seen"] > timeout:
                    to_delete.append(k)
            for k in to_delete:
                del conn_table[k]
        time.sleep(10)

def detect_protocol(pkt):
    # Return strings like "HTTP", "DNS", "SSH", "OTHER"
    # Simple heuristics: check ports and payload
    # Prefer payload detection when available.
    if pkt.haslayer(UDP):
        # DNS: typically dst port 53 or DNS-like payload
        if pkt.dport == 53 or pkt.sport == 53:
            return "DNS"
    if pkt.haslayer(TCP):
       # Common service port heuristics
        if pkt.dport in (80, 8080) or pkt.sport in (80,8080):
            # payload inspection for HTTP request lines
            if pkt.haslayer(Raw):
                payload = bytes(pkt[Raw].load)
                if payload.startswith(b"GET ") or payload.startswith(b"POST ") or b"HTTP/" in payload[:20]:
                    return "HTTP"
            return "HTTP"
        if pkt.dport == 22 or pkt.sport == 22:
            return "SSH"
        if pkt.dport == 443 or pkt.sport == 443:
            return "TLS"
    # Fallback: check HTTP-like payload on nonstandard port
    if pkt.haslayer(Raw):
        p = bytes(pkt[Raw].load)
        if p.startswith(b"GET ") or p.startswith(b"POST ") or b"Host: " in p[:200]:
            return "HTTP"
    return "OTHER"

# ----------------------------
# Decision function
# ----------------------------
def decide_packet(scapy_pkt):
    # default action: accept
    src = scapy_pkt.src
    dst = scapy_pkt.dst
    # 1) Whitelist has priority
    if src in rules["allowed_ips"] or dst in rules["allowed_ips"]:
        counters["accepted_whitelist"] += 1
        return "ACCEPT", "whitelist"

    # 2) Blocked IP
    if src in rules["blocked_ips"] or dst in rules["blocked_ips"]:
        counters["dropped_blocked_ip"] += 1
        return "DROP", "blocked_ip"

    # 3) Blocked ports
    if scapy_pkt.haslayer(TCP):
        dport = scapy_pkt[TCP].dport
        sport = scapy_pkt[TCP].sport
        if dport in rules["blocked_ports"] or sport in rules["blocked_ports"]:
            counters["dropped_blocked_port"] += 1
            return "DROP", "blocked_port"

    # 4) Rate limiting (per source IP)
    # We'll count 1 token per packet; adjust if you want bytes-based.
    rb = rate_buckets[src]
    # ensure bucket rate matches current config
    rb.rate = rules["ratelimit_per_ip_per_sec"]
    rb.capacity = rules["ratelimit_per_ip_per_sec"]
    allowed = rb.consume(1)
    if not allowed:
        counters["dropped_rate_limit"] += 1

        return "DROP", "rate_limit"

    # 5) Protocol-based inspection (example: deny DNS responses to suspicious queries)
    proto = detect_protocol(scapy_pkt)
    if proto == "DNS":
        # For demo: allow normal DNS, but optionally detect suspicious long queries.
        # Real DNS inspection requires parsing payload with dnslib or scapy DNS layer.
        counters["accepted_dns"] += 1
    if proto == "HTTP":
        # crude content inspection: drop requests that contain suspicious strings
        if scapy_pkt.haslayer(Raw):
            payload = bytes(scapy_pkt[Raw].load).lower()
            if b"evil" in payload or b"malicious" in payload:
                counters["dropped_http_content"] += 1
                return "DROP", "http_bad_payload"
        counters["accepted_http"] += 1

    # 6) Stateful tracking (only for TCP, simple)
    if scapy_pkt.haslayer(TCP):
        update_conn_state(scapy_pkt)
        counters["accepted_tcp"] += 1

    counters["accepted"] += 1
    return "ACCEPT", "default"

# ----------------------------
# NFQUEUE callback
def process_packet(pkt):
    try:
        scapy_pkt = IP(pkt.get_payload())
    except Exception as e:
        pkt.accept()
        return

    action, reason = decide_packet(scapy_pkt)

    if action == "DROP":
        pkt.drop()
        # minimal console log for visibility
        if counters["dropped_blocked_ip"] + counters["dropped_blocked_port"] + counters["dropped_rate_limit"] + counters["dropped_http_content"] > 0:
            print(f"[DROP] {reason} {scapy_pkt.src} -> {scapy_pkt.dst}")
    else:
        pkt.accept()

# ----------------------------
# Small admin thread: periodic logging to console
# ----------------------------
def stats_printer():
    while True:
        time.sleep(5)
        with lock:
            uptime = time.time() - start_time
            print("=== stats === uptime:{:.0f}s total_accepted:{:d} total_dropped:{:d}".format(
               uptime,
                counters.get("accepted",0),
                counters.get("dropped_blocked_ip",0) + counters.get("dropped_blocked_port",0) + counters.get("dropped_rate_limit",0) + counters.get("dropped_http_con>
            ))
            # print few counters
            for k in ("accepted","accepted_http","accepted_dns","dropped_rate_limit","dropped_blocked_ip","dropped_blocked_port","dropped_http_content"):
                print(f"  {k}: {counters.get(k,0)}")
            print("Conn table size:", len(conn_table))
            print("-----------------------")

# ----------------------------
# Main
# ----------------------------
if __name__ == "__main__":
    # Load rules initially
    load_rules()

    # Start background threads
    t1 = threading.Thread(target=watch_rules_file, daemon=True)
    t1.start()
    t2 = threading.Thread(target=cleanup_conn_table, daemon=True)
    t2.start()
    t3 = threading.Thread(target=stats_printer, daemon=True)
    t3.start()

    nfqueue = NetfilterQueue()
    try:
       nfqueue.bind(1, process_packet)
        print("[*] Firewall running - NFQUEUE #1 (Ctrl+C to stop)")
        nfqueue.run()
    except KeyboardInterrupt:
        print("\nStopping firewall...")
    finally:
        nfqueue.unbind()


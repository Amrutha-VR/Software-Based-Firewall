#!/usr/bin/env python3
import json, time, threading, os, csv
from netfilterqueue import NetfilterQueue
from scapy.all import IP, TCP, UDP, Raw
from collections import defaultdict, deque

import pandas as pd
import numpy as np
import matplotlib.pyplot as plt

RULES_FILE = "rules.json"
LOG_FILE = "traffic_log.csv"

lock = threading.Lock()

rules = {
    "blocked_ips": set(),
    "allowed_ips": set(),
    "blocked_ports": set(),
    "ratelimit_per_ip_per_sec": 20,
    "conn_timeout": 10
}

counters = defaultdict(int)
start_time = time.time()

# Store packet metadata
packet_log = []

# ----------------------------
# Token Bucket
# ----------------------------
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
conn_table = {}

# ----------------------------
# RULE LOADING
# ----------------------------
def load_rules():
    global rules, rate_buckets
    try:
        with open(RULES_FILE, "r") as f:
            j = json.load(f)
    except Exception:
        return

    with lock:
        rules["blocked_ips"] = set(j.get("blocked_ips", []))
        rules["allowed_ips"] = set(j.get("allowed_ips", []))
        rules["blocked_ports"] = set(j.get("blocked_ports", []))
        rules["ratelimit_per_ip_per_sec"] = j.get("ratelimit_per_ip_per_sec", 20)
        rules["conn_timeout"] = j.get("conn_timeout", 10)
        rate_buckets = defaultdict(lambda: TokenBucket(rules["ratelimit_per_ip_per_sec"]))

def watch_rules_file():
    last_mtime = 0
    while True:
        try:
            m = os.path.getmtime(RULES_FILE)
            if m != last_mtime:
                last_mtime = m
                load_rules()
        except:
            pass
        time.sleep(1)

# ----------------------------
# PROTOCOL DETECTION
# ----------------------------
def detect_protocol(pkt):
    if pkt.haslayer(UDP) and (pkt.dport == 53 or pkt.sport == 53):
        return "DNS"
    if pkt.haslayer(TCP):
        if pkt.dport in (80, 8080) or pkt.sport in (80, 8080):
            return "HTTP"
        if pkt.dport == 22 or pkt.sport == 22:
            return "SSH"
        if pkt.dport == 443 or pkt.sport == 443:
            return "TLS"
    return "OTHER"

# ----------------------------
# METADATA LOGGING
# ----------------------------
def log_packet(pkt, proto):
    entry = {
        "time": time.time(),
        "src": pkt.src,
        "dst": pkt.dst,
        "protocol": proto,
        "size": len(pkt)
    }
    if pkt.haslayer(TCP) or pkt.haslayer(UDP):
        entry["sport"] = pkt.sport
        entry["dport"] = pkt.dport
    else:
        entry["sport"] = 0
        entry["dport"] = 0

    packet_log.append(entry)

# ----------------------------
# DECISION ENGINE
# ----------------------------
def decide_packet(pkt):
    src = pkt.src
    dst = pkt.dst

    if src in rules["allowed_ips"]:
        return "ACCEPT", "whitelist"

    if src in rules["blocked_ips"]:
        return "DROP", "blocked_ip"

    if pkt.haslayer(TCP):
        if pkt[TCP].dport in rules["blocked_ports"]:
            return "DROP", "blocked_port"

    rb = rate_buckets[src]
    if not rb.consume():
        return "DROP", "rate_limit"

    proto = detect_protocol(pkt)

    if proto == "HTTP" and pkt.haslayer(Raw):
        payload = bytes(pkt[Raw].load).lower()
        if b"malicious" in payload:
            return "DROP", "bad_payload"

    return "ACCEPT", proto

# ----------------------------
# NFQUEUE CALLBACK
# ----------------------------
def process_packet(pkt):
    try:
        scapy_pkt = IP(pkt.get_payload())
    except:
        pkt.accept()
        return

    action, proto = decide_packet(scapy_pkt)

    log_packet(scapy_pkt, proto)

    if action == "DROP":
        pkt.drop()
    else:
        pkt.accept()

# ----------------------------
# ANALYTICS ENGINE
# ----------------------------
def analyze_traffic():
    while True:
        time.sleep(15)

        if len(packet_log) < 50:
            continue

        df = pd.DataFrame(packet_log)

        # Protocol distribution
        proto_counts = df["protocol"].value_counts()

        # Traffic over time
        df["time_bin"] = (df["time"] - df["time"].min()).astype(int)
        traffic = df.groupby("time_bin").size()

        # Anomaly detection using NumPy
        mean = np.mean(traffic)
        std = np.std(traffic)

        spikes = traffic[traffic > mean + 2 * std]

        print("\n[ANALYSIS]")
        print("Protocol Distribution:\n", proto_counts)
        print("Traffic spikes:\n", spikes)

        # Save CSV
        df.to_csv(LOG_FILE, index=False)

        # Plot graphs
        plt.figure()
        proto_counts.plot(kind="bar")
        plt.title("Protocol Distribution")
        plt.savefig("protocols.png")
        plt.close()

        plt.figure()
        traffic.plot()
        plt.title("Traffic Over Time")
        plt.savefig("traffic.png")
        plt.close()

# ----------------------------
# MAIN
# ----------------------------
if __name__ == "__main__":
    load_rules()

    threading.Thread(target=watch_rules_file, daemon=True).start()
    threading.Thread(target=analyze_traffic, daemon=True).start()

    nfqueue = NetfilterQueue()
    try:
        nfqueue.bind(1, process_packet)
        print("[*] Firewall running...")
        nfqueue.run()
    except KeyboardInterrupt:
        print("Stopping firewall...")
    finally:
        nfqueue.unbind()

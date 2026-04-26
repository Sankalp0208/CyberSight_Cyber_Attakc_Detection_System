from scapy.all import sniff, conf, IP, ICMP, TCP
import joblib
import os
from queue import Queue
import time

from .feature_mapper import map_packet_to_features
from .preprocess_live import preprocess_live
from .alert import send_alert

# ==============================
# GLOBAL QUEUE
# ==============================
packet_queue = Queue()

# ==============================
# LOAD MODEL
# ==============================
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

model = joblib.load(os.path.join(BASE_DIR, "models", "gb_model.pkl"))
label_encoder = joblib.load(os.path.join(BASE_DIR, "models", "label_encoder.pkl"))

# ==============================
# SCAPY CONFIG
# ==============================
conf.use_pcap = True

# ==============================
# TRAFFIC STORAGE
# ==============================
traffic_counter = {}

TIME_WINDOW = 5
DOS_THRESHOLD = 30
ICMP_THRESHOLD = 10
TCP_THRESHOLD = 25

# ==============================
# ANTI-SPAM CONTROL
# ==============================
seen_attacks = set()
GLOBAL_COOLDOWN = 15
last_global_alert_time = 0


def process_packet(packet):
    global last_global_alert_time

    try:
        attack_label = "normal"
        src_ip = "unknown"
        current_time = time.time()

        if packet.haslayer(IP):
            src_ip = packet[IP].src

            if src_ip not in traffic_counter:
                traffic_counter[src_ip] = []

            traffic_counter[src_ip].append(current_time)

            traffic_counter[src_ip] = [
                t for t in traffic_counter[src_ip]
                if current_time - t < TIME_WINDOW
            ]

            packet_count = len(traffic_counter[src_ip])

            if packet_count > DOS_THRESHOLD:
                attack_label = "DoS Attack"

            elif packet.haslayer(ICMP) and packet_count > ICMP_THRESHOLD:
                attack_label = "ICMP Flood"

            elif packet.haslayer(TCP) and packet_count > TCP_THRESHOLD:
                attack_label = "TCP Flood"

        if attack_label == "normal":
            return

        key = f"{attack_label}-{src_ip}"

        if key in seen_attacks:
            return

        if current_time - last_global_alert_time < GLOBAL_COOLDOWN:
            return

        seen_attacks.add(key)
        last_global_alert_time = current_time

        message = f"{attack_label} from {src_ip}"

        packet_queue.put(message)
        send_alert(message)

    except:
        pass


def start_detection():
    sniff(prn=process_packet, store=0)
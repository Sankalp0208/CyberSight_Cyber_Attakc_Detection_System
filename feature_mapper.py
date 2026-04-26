from scapy.layers.inet import IP, TCP, UDP, ICMP

def map_packet_to_features(packet):
    try:
        features = {}

        # Protocol type
        if packet.haslayer(TCP):
            proto = "tcp"
        elif packet.haslayer(UDP):
            proto = "udp"
        elif packet.haslayer(ICMP):
            proto = "icmp"
        else:
            proto = "other"

        features['protocol_type'] = proto

        # Basic features
        features['duration'] = 0
        features['service'] = "http"
        features['flag'] = "SF"
        features['src_bytes'] = len(packet)
        features['dst_bytes'] = len(packet.payload)

        # Fill remaining features
        for i in range(35):
            features[f'dummy_{i}'] = 0

        return features

    except:
        return None
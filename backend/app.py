from flask_cors import CORS
from flask import Flask, request, jsonify
import torch
from GAN_model_creation import Generator, latent_dim, feature_dim, n_classes, attack_map
from scapy.all import IP, TCP, wrpcap, Ether, send
import random
import os
from joblib import load

app = Flask(__name__)
CORS(app)
os.makedirs('static', exist_ok=True)

device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
generator = Generator(latent_dim, feature_dim, n_classes).to(device)
generator.load_state_dict(torch.load("generator_cgan.pth", map_location=device))
generator.eval()

# Load the scaler for denormalization
scaler = load('scaler.bin')

def denormalize_features(features):
    # features: np array (can be 1D or 2D)
    return features * scaler.scale_ + scaler.mean_

def feature_vector_to_packets(features, dst_ip="192.168.56.103", dst_port=80):
    total_fwd = int(max(1, abs(features[1])))
    total_bwd = int(max(1, abs(features[2])))
    fwd_pkt_len_max = int(max(100, abs(features[5])))
    bwd_pkt_len_max = int(max(100, abs(features[9])))
    flow_duration = float(abs(features[0]))
    syn_cnt = int(max(1, abs(features[39])))
    ack_cnt = int(max(1, abs(features[41])))
    rst_cnt = int(max(0, abs(features[40])))
    fin_cnt = int(max(0, abs(features[38])))
    packets = []
    n_total = total_fwd + total_bwd
    iat = flow_duration / n_total if n_total > 0 else 0.01
    print(f"SYN: {syn_cnt}, ACK: {ack_cnt}, RST: {rst_cnt}, FIN: {fin_cnt}, FWD: {total_fwd}, BWD: {total_bwd}")

    for _ in range(syn_cnt):
        pkt = IP(dst=dst_ip)/TCP(sport=random.randint(1024,65535), dport=dst_port, flags='S')/(b'X'*(fwd_pkt_len_max-40))
        packets.append(pkt)
    for _ in range(ack_cnt):
        pkt = IP(dst=dst_ip)/TCP(sport=random.randint(1024,65535), dport=dst_port, flags='A')/(b'X'*(fwd_pkt_len_max-40))
        packets.append(pkt)
    for _ in range(rst_cnt):
        pkt = IP(dst=dst_ip)/TCP(sport=random.randint(1024,65535), dport=dst_port, flags='R')/(b'X'*(fwd_pkt_len_max-40))
        packets.append(pkt)
    for _ in range(fin_cnt):
        pkt = IP(dst=dst_ip)/TCP(sport=random.randint(1024,65535), dport=dst_port, flags='F')/(b'X'*(fwd_pkt_len_max-40))
        packets.append(pkt)
    for _ in range(total_bwd):
        pkt = IP(dst=dst_ip)/TCP(sport=dst_port, dport=random.randint(1024,65535), flags='A')/(b'Y'*(bwd_pkt_len_max-40))
        packets.append(pkt)
    return packets

@app.route('/generate', methods=['POST'])
def generate_attack():
    req = request.get_json()
    attack_type = req["attack_type"]
    n = int(req.get("n", 5))
    label_code = attack_map[attack_type]
    z = torch.randn(n, latent_dim, device=device)
    labels = torch.full((n,), label_code, dtype=torch.int64, device=device)
    with torch.no_grad():
        samples = generator(z, labels).cpu().numpy()
    # Denormalize before sending to frontend
    samples_denorm = denormalize_features(samples)
    plot_urls = [
        '/static/top_changed_features.png',
        '/static/feature_means.png',
        '/static/distribution.png',
        '/static/real_vs_synthetic_dist.png'
    ]
    return jsonify({"samples": samples_denorm.tolist(), "plot_urls": plot_urls})

@app.route('/test_on_server', methods=['POST'])
def test_on_server():
    data = request.get_json()
    attack_type = data.get("attack_type")
    n = int(data.get("n", 5))
    label_code = attack_map[attack_type]
    z = torch.randn(n, latent_dim, device=device)
    labels = torch.full((n,), label_code, dtype=torch.int64, device=device)
    with torch.no_grad():
        samples = generator(z, labels).cpu().numpy()
    samples_denorm = denormalize_features(samples)
    top_k = min(n, 5)
    selected_index = random.randint(0, top_k-1)
    selected_features = samples_denorm[selected_index]
    print("selected_features : ",selected_features)
    dst_ip = "192.168.56.103"
    dst_port = 1234
    packets = feature_vector_to_packets(selected_features, dst_ip=dst_ip, dst_port=dst_port)
    print("packets : ",packets)
    pcap_path = os.path.join("static", "synthetic_attack.pcap")
    wrpcap(pcap_path, packets)
    sent_count = 0
    print(f"Number of packets to send: {len(packets)}")
    for pkt in packets:
        send(pkt, iface="Ethernet 2", verbose=True)
        sent_count += 1
    print(f"Sent {sent_count} packets.")
    return jsonify({
        "status": "pcap_created_and_sent",
        "pcap_url": "/static/synthetic_attack.pcap",
        "selected_record_index": selected_index,
        "samples": samples_denorm.tolist()  # Send denormalized (real-range) samples
    })

if __name__ == "__main__":
    app.run(debug=True)

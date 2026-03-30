import pandas as pd
import numpy as np
from sklearn.preprocessing import StandardScaler
from joblib import dump

features = [
    'Flow Duration','Total Fwd Packets','Total Backward Packets','Total Length of Fwd Packets',
    'Total Length of Bwd Packets','Fwd Packet Length Max','Fwd Packet Length Min','Fwd Packet Length Mean',
    'Fwd Packet Length Std','Bwd Packet Length Max','Bwd Packet Length Min','Bwd Packet Length Mean',
    'Bwd Packet Length Std','Flow Bytes/s','Flow Packets/s','Flow IAT Mean','Flow IAT Std','Flow IAT Max',
    'Flow IAT Min','Fwd IAT Total','Fwd IAT Mean','Fwd IAT Std','Fwd IAT Max','Fwd IAT Min','Bwd IAT Total',
    'Bwd IAT Mean','Bwd IAT Std','Bwd IAT Max','Bwd IAT Min','Fwd PSH Flags','Bwd PSH Flags','Fwd URG Flags',
    'Bwd URG Flags','Min Packet Length','Max Packet Length','Packet Length Mean','Packet Length Std',
    'Packet Length Variance','FIN Flag Count','SYN Flag Count','RST Flag Count','ACK Flag Count',
    'Active Mean','Active Std','Idle Mean','Idle Std'
]

def load_attack_csv(path, label, feature_list, nrows=10000):
    df = pd.read_csv(path, nrows=nrows)
    df.columns = df.columns.str.strip()
    feature_list = [f.strip() for f in feature_list]
    df = df[df['Label'].str.strip() == label]
    df = df.loc[:, feature_list]
    df = df.replace([np.inf, -np.inf], np.nan)
    df = df.fillna(0)
    return df.values

# Load up to 10,000 records from each
dns = load_attack_csv(r'E:\AI_Project\dataset\DrDoS_DNS.csv', 'DrDoS_DNS', features, nrows=10000)
udp = load_attack_csv(r'E:\AI_Project\dataset\DrDoS_UDP.csv', 'DrDoS_UDP', features, nrows=10000)
syn = load_attack_csv(r'E:\AI_Project\dataset\Syn.csv', 'Syn', features, nrows=10000)

all_data = np.vstack([dns, udp, syn])  # shape: (N, num_features)

scaler = StandardScaler()
scaler.fit(all_data)
dump(scaler, 'scaler.bin')
print("Scaler saved as scaler.bin")

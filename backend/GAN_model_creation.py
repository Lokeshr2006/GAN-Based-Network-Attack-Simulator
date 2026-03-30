import pandas as pd
import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset
from sklearn.preprocessing import StandardScaler
import matplotlib.pyplot as plt
from sklearn.decomposition import PCA
from scipy.stats import ks_2samp
import os
from joblib import dump, load

os.makedirs('static', exist_ok=True)

def save_and_clear_plot(path):
    plt.savefig(path, bbox_inches='tight')
    plt.close()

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

# Map attack label strings to class indices
attack_map = {'DrDoS_DNS': 0, 'DrDoS_UDP': 1, 'Syn': 2}
n_classes = len(attack_map)
latent_dim = 64
feature_dim = len(features)

class Generator(nn.Module):
    def __init__(self, latent_dim, feature_dim, n_classes):
        super().__init__()
        self.label_emb = nn.Embedding(n_classes, n_classes)
        self.model = nn.Sequential(
            nn.Linear(latent_dim + n_classes, 128),
            nn.BatchNorm1d(128),
            nn.ReLU(),
            nn.Linear(128, 256),
            nn.BatchNorm1d(256),
            nn.ReLU(),
            nn.Linear(256, 128),
            nn.BatchNorm1d(128),
            nn.ReLU(),
            nn.Linear(128, feature_dim)
        )
    def forward(self, z, labels):
        label_input = self.label_emb(labels)
        gen_input = torch.cat([z, label_input], dim=1)
        return self.model(gen_input)

class Discriminator(nn.Module):
    def __init__(self, feature_dim, n_classes):
        super().__init__()
        self.label_emb = nn.Embedding(n_classes, n_classes)
        self.model = nn.Sequential(
            nn.Linear(feature_dim + n_classes, 128),
            nn.LeakyReLU(0.2),
            nn.Linear(128, 256),
            nn.LeakyReLU(0.2),
            nn.Linear(256, 128),
            nn.LeakyReLU(0.2),
            nn.Linear(128, 1),
            nn.Sigmoid()
        )
    def forward(self, x, labels):
        label_input = self.label_emb(labels)
        d_input = torch.cat([x, label_input], dim=1)
        return self.model(d_input)

def preprocess_ddos_csv(file_path, features, attack_label, label_code, nrows=30000):
    df = pd.read_csv(file_path, nrows=nrows, low_memory=False)
    df.columns = df.columns.str.strip()
    features = [f.strip() for f in features]
    df = df[df['Label'].str.strip() == attack_label]
    df = df.loc[:, features]
    df = df.replace([np.inf, -np.inf], np.nan)
    df = df.fillna(0)
    scaler = StandardScaler()
    dump(scaler, 'scaler.bin')
    X = scaler.fit_transform(df.values)
    y = np.full((len(df),), label_code)
    return X, y

def train_and_save_cgan(n_epochs=100):
    # Load all attacks and concatenate
    dns_X, dns_y = preprocess_ddos_csv(
        r'E:\AI_Project\dataset\DrDoS_DNS.csv', features, 'DrDoS_DNS', attack_map['DrDoS_DNS'])
    udp_X, udp_y = preprocess_ddos_csv(
        r'E:\AI_Project\dataset\DrDoS_UDP.csv', features, 'DrDoS_UDP', attack_map['DrDoS_UDP'])
    syn_X, syn_y = preprocess_ddos_csv(
        r'E:\AI_Project\dataset\Syn.csv', features, 'Syn', attack_map['Syn'])

    full_X = np.vstack([dns_X, udp_X, syn_X])
    full_y = np.concatenate([dns_y, udp_y, syn_y])

    X_tensor = torch.tensor(full_X, dtype=torch.float32)
    y_tensor = torch.tensor(full_y, dtype=torch.int64)
    dataset = TensorDataset(X_tensor, y_tensor)
    dataloader = DataLoader(dataset, batch_size=128, shuffle=True)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    generator = Generator(latent_dim, feature_dim, n_classes).to(device)
    discriminator = Discriminator(feature_dim, n_classes).to(device)
    g_optimizer = torch.optim.Adam(generator.parameters(), lr=0.0002)
    d_optimizer = torch.optim.Adam(discriminator.parameters(), lr=0.00005)
    loss_fn = nn.BCELoss()
    g_updates = 2
    alpha = 0.5

    for epoch in range(n_epochs):
        for real_data, labels in dataloader:
            real_data = real_data.to(device)
            labels = labels.to(device)
            batch_size = real_data.size(0)
            real_labels = torch.ones(batch_size, 1, device=device)
            fake_labels = torch.zeros(batch_size, 1, device=device)

            z = torch.randn(batch_size, latent_dim, device=device)
            gen_labels = labels
            fake_data = generator(z, gen_labels)
            d_loss_real = loss_fn(discriminator(real_data, labels), real_labels)
            d_loss_fake = loss_fn(discriminator(fake_data.detach(), gen_labels), fake_labels)
            d_loss = d_loss_real + d_loss_fake
            d_optimizer.zero_grad()
            d_loss.backward()
            d_optimizer.step()

            for _ in range(g_updates):
                z = torch.randn(batch_size, latent_dim, device=device)
                gen_labels = labels
                fake_data = generator(z, gen_labels)
                g_loss = loss_fn(discriminator(fake_data, gen_labels), real_labels)

                with torch.no_grad():
                    real_batch_means = torch.mean(real_data, dim=0)
                fake_batch_means = torch.mean(fake_data, dim=0)
                feature_matching_loss = torch.mean((fake_batch_means - real_batch_means) ** 2)
                total_g_loss = g_loss + alpha * feature_matching_loss

                g_optimizer.zero_grad()
                total_g_loss.backward()
                g_optimizer.step()
        print(f"Epoch {epoch+1}/{n_epochs} | D Loss: {d_loss.item():.4f} | G Loss: {g_loss.item():.4f} | FM Loss: {feature_matching_loss.item():.4f}")

    # Generate data by attack type: "conditioned" generation (e.g. DNS or Syn or UDP)
    attack_label = 'DrDoS_DNS' # Change this to 'DrDoS_UDP' or 'Syn' as needed!
    N = 1000
    z = torch.randn(N, latent_dim, device=device)
    gen_labels = torch.full((N,), attack_map[attack_label], dtype=torch.int64, device=device)
    synthetic_attacks = generator(z, gen_labels).detach().cpu().numpy()

    real_attacks = full_X[full_y == attack_map[attack_label]]
    real_means = np.mean(real_attacks, axis=0)
    syn_means  = np.mean(synthetic_attacks, axis=0)
    feature_diff = syn_means - real_means

    df = pd.DataFrame({'feature': features, 'real': real_means, 'synthetic': syn_means, 'diff': feature_diff})
    top_diff = df.reindex(df['diff'].abs().sort_values(ascending=False).index).head(10)
    plt.bar(top_diff['feature'], top_diff['diff'])
    plt.xticks(rotation=90)
    plt.title("Top Changed Features in Synthetic Attacks")
    save_and_clear_plot('static/top_changed_features.png')

    plt.figure(figsize=(12,5))
    indices = np.arange(len(features))
    plt.bar(indices-0.2, real_means, width=0.4, label='Real', alpha=0.7)
    plt.bar(indices+0.2, syn_means,  width=0.4, label='Synthetic', alpha=0.7)
    plt.xticks(indices, features, rotation=90)
    plt.legend()
    plt.title("Feature Means: Real vs Synthetic")
    plt.tight_layout()
    save_and_clear_plot('static/feature_means.png')

    feature_idx = np.random.choice(range(len(features)))
    plt.hist(real_attacks[:, feature_idx], alpha=0.5, label='Real', bins=50)
    plt.hist(synthetic_attacks[:, feature_idx], alpha=0.5, label='Synthetic', bins=50)
    plt.legend()
    plt.title(f"Distribution on feature: {features[feature_idx]}")
    save_and_clear_plot('static/distribution.png')

    combined = np.vstack([real_attacks, synthetic_attacks])
    labels = np.array([0]*len(real_attacks) + [1]*len(synthetic_attacks))
    pca = PCA(n_components=2)
    proj = pca.fit_transform(combined)
    plt.figure(figsize=(8,6))
    plt.scatter(proj[labels==0,0], proj[labels==0,1], label='Real', alpha=0.6)
    plt.scatter(proj[labels==1,0], proj[labels==1,1], label='Synthetic', alpha=0.6)
    plt.legend()
    plt.title("PCA: Real vs Synthetic Distribution")
    save_and_clear_plot('static/real_vs_synthetic_dist.png')

    # KS Test
    top_features = top_diff['feature'].values[:5]
    print("Statistical similarity tests (KS test) on top features:")
    for feat in top_features:
        idx = features.index(feat)
        real_vals = real_attacks[:, idx]
        syn_vals = synthetic_attacks[:, idx]
        ks_stat, p_value = ks_2samp(real_vals, syn_vals)
        print(f"Feature: {feat}, KS Statistic: {ks_stat:.4f}, p-value: {p_value:.4f}")
        if p_value > 0.05:
            print("  -> Distributions similar (fail to reject null hypothesis)")
        else:
            print("  -> Distributions differ (reject null hypothesis)")

    torch.save(generator.state_dict(), "generator_cgan.pth")
    torch.save(discriminator.state_dict(), "discriminator_cgan.pth")
    print("Sample synthetic output:")
    print(synthetic_attacks[:10])

if __name__ == "__main__":
    train_and_save_cgan(n_epochs=100)

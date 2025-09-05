# backend/main.py
# FastAPI Backend for AI-Powered IDS with Command Line and File Logging
# Requirements: pip install fastapi uvicorn scapy pandas numpy torch sklearn matplotlib

import logging
from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
import shutil
import os
import scapy.all as scapy
import csv
import pandas as pd
import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset
from sklearn.preprocessing import StandardScaler, OneHotEncoder
from sklearn.model_selection import train_test_split
import re
import pickle

# Configure logging to output to console and file
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(),  # Outputs to console
        logging.FileHandler('ids.log')  # Outputs to ids.log
    ]
)
logger = logging.getLogger(__name__)

app = FastAPI()

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],  # Allow frontend origin
    allow_credentials=True,
    allow_methods=["*"],  # Allow all methods (GET, POST, OPTIONS, etc.)
    allow_headers=["*"],  # Allow all headers
)

# Directories
UPLOAD_DIR = "uploads"
CSV_DIR = "csvs"
MODEL_DIR = "models"
ANOMALY_DIR = "anomalies"
os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(CSV_DIR, exist_ok=True)
os.makedirs(MODEL_DIR, exist_ok=True)
os.makedirs(ANOMALY_DIR, exist_ok=True)

# Model Parameters
RANDOM_STATE = 42
BATCH_SIZE = 256
EPOCHS = 40
LR = 1e-3
LATENT_DIM = 8
THRESHOLD_FACTOR = 3.0
DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")
logger.info(f"Using device: {DEVICE}")

# Helper functions
def extract_protocol(info_str):
    s = str(info_str)
    for key in ["TCP", "UDP", "ICMPv6", "ICMP", "DNS", "HTTP", "ARP", "IPv6", "Ether"]:
        if key in s:
            if "ICMPv6" in key: return "ICMP"
            if key == "IPv6": return "IPv6"
            return key
    return "OTHER"

def extract_tcp_flag(info_str):
    s = str(info_str)
    m = re.search(r'\b([FSRPAU]+)\b', s)
    m2 = re.search(r':\w+\s+([FSRPAU]{1,2})$', s)
    if m2:
        return m2.group(1)
    elif m:
        return m.group(1)
    return "NONE"

def extract_dst_port(info_str):
    s = str(info_str)
    m = re.search(r'>.*:([0-9]+)\b', s)
    if m:
        return int(m.group(1))
    m2 = re.search(r':(http|https|dns|domain|ftp|ssh)\b', s, flags=re.IGNORECASE)
    if m2:
        name = m2.group(1).lower()
        name_map = {"http":80,"https":443,"dns":53,"domain":53,"ftp":21,"ssh":22}
        return name_map.get(name, 0)
    return 0

def is_dns_query(info_str):
    return 1 if "DNS Qry" in str(info_str) or "DNS" in str(info_str) and "Qry" in str(info_str) else 0

class Autoencoder(nn.Module):
    def __init__(self, input_dim, latent_dim):
        super().__init__()
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 64),
            nn.ReLU(),
            nn.Linear(64, 32),
            nn.ReLU(),
            nn.Linear(32, latent_dim),
            nn.ReLU()
        )
        self.decoder = nn.Sequential(
            nn.Linear(latent_dim, 32),
            nn.ReLU(),
            nn.Linear(32, 64),
            nn.ReLU(),
            nn.Linear(64, input_dim)
        )
    def forward(self, x):
        z = self.encoder(x)
        out = self.decoder(z)
        return out

@app.post("/upload_convert")
async def upload_convert(file: UploadFile = File(...)):
    try:
        logger.info(f"Uploading file: {file.filename}")
        pcap_path = os.path.join(UPLOAD_DIR, file.filename)
        with open(pcap_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)
        logger.info(f"Saved PCAPNG to {pcap_path}")
        
        packets = scapy.rdpcap(pcap_path)
        logger.info(f"Read {len(packets)} packets from {pcap_path}")
        csv_path = os.path.join(CSV_DIR, file.filename.replace(".pcapng", ".csv"))
        
        with open(csv_path, mode='w', newline='') as csv_file:
            writer = csv.writer(csv_file)
            writer.writerow(["No", "Time", "Source", "Destination", "Protocol", "Length", "Info"])
            for i, pkt in enumerate(packets):
                try:
                    src = pkt[0].src if hasattr(pkt[0], 'src') else ''
                    dst = pkt[0].dst if hasattr(pkt[0], 'dst') else ''
                    proto = pkt.summary().split()[0]
                    length = len(pkt)
                    info = pkt.summary()
                    writer.writerow([i+1, pkt.time, src, dst, proto, length, info])
                except Exception as e:
                    logger.warning(f"Skipped packet {i+1}: {str(e)}")
        
        logger.info(f"CSV saved to {csv_path}")
        return {"message": "Conversion successful", "csv_path": csv_path}
    except Exception as e:
        logger.error(f"Error in upload_convert: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/train_model")
async def train_model(csv_filename: str):
    try:
        logger.info(f"Training model with CSV: {csv_filename}")
        csv_path = os.path.join(CSV_DIR, csv_filename)
        if not os.path.exists(csv_path):
            logger.error(f"CSV file not found: {csv_path}")
            raise HTTPException(status_code=404, detail="CSV not found")
        
        df = pd.read_csv(csv_path)
        logger.info(f"Loaded {len(df)} rows from {csv_path}")
        df['Protocol_parsed'] = df['Info'].apply(extract_protocol)
        df['TCP_Flag'] = df['Info'].apply(extract_tcp_flag)
        df['Dst_Port'] = df['Info'].apply(extract_dst_port)
        df['DNS_Qry'] = df['Info'].apply(is_dns_query)
        df['Time'] = pd.to_numeric(df['Time'], errors='coerce')
        df = df.sort_values('Time').reset_index(drop=True)
        df['Time_delta'] = df['Time'].diff().fillna(0.0)
        df['Length'] = pd.to_numeric(df['Length'], errors='coerce').fillna(0)
        df['Src_id'] = df['Source'].astype(str).astype('category').cat.codes
        df['Dst_id'] = df['Destination'].astype(str).astype('category').cat.codes
        
        numeric_cols = ['Length', 'Time_delta', 'Dst_Port', 'DNS_Qry', 'Src_id', 'Dst_id']
        protocol_ohe = OneHotEncoder(sparse_output=False, handle_unknown='ignore')
        tcpflag_ohe = OneHotEncoder(sparse_output=False, handle_unknown='ignore')
        proto_matrix = protocol_ohe.fit_transform(df[['Protocol_parsed']])
        flag_matrix = tcpflag_ohe.fit_transform(df[['TCP_Flag']])
        X_numeric = df[numeric_cols].values.astype(float)
        X = np.hstack([X_numeric, proto_matrix, flag_matrix])
        logger.info(f"Feature matrix shape: {X.shape}")
        
        X_train, X_val = train_test_split(X, test_size=0.2, random_state=RANDOM_STATE)
        scaler = StandardScaler()
        X_train = scaler.fit_transform(X_train)
        X_val = scaler.transform(X_val)
        
        train_tensor = torch.tensor(X_train, dtype=torch.float32).to(DEVICE)
        val_tensor = torch.tensor(X_val, dtype=torch.float32).to(DEVICE)
        train_loader = DataLoader(TensorDataset(train_tensor, train_tensor), batch_size=BATCH_SIZE, shuffle=True)
        val_loader = DataLoader(TensorDataset(val_tensor, val_tensor), batch_size=BATCH_SIZE, shuffle=False)
        
        input_dim = X.shape[1]
        model = Autoencoder(input_dim=input_dim, latent_dim=LATENT_DIM).to(DEVICE)
        optimizer = torch.optim.Adam(model.parameters(), lr=LR)
        criterion = nn.MSELoss()
        
        best_val_loss = float('inf')
        for epoch in range(1, EPOCHS+1):
            model.train()
            train_loss = 0.0
            for xb, _ in train_loader:
                optimizer.zero_grad()
                out = model(xb)
                loss = criterion(out, xb)
                loss.backward()
                optimizer.step()
                train_loss += loss.item() * xb.size(0)
            train_loss /= len(train_loader.dataset)
            
            model.eval()
            val_loss = 0.0
            with torch.no_grad():
                for xb, _ in val_loader:
                    out = model(xb)
                    loss = criterion(out, xb)
                    val_loss += loss.item() * xb.size(0)
            val_loss /= len(val_loader.dataset)
            
            if epoch % 5 == 0 or epoch == 1:
                logger.info(f"Epoch {epoch}/{EPOCHS}  Train Loss: {train_loss:.6f}  Val Loss: {val_loss:.6f}")
            
            if val_loss < best_val_loss:
                best_val_loss = val_loss
                model_path = os.path.join(MODEL_DIR, "best_autoencoder.pth")
                torch.save(model.state_dict(), model_path)
                logger.info(f"Saved model with val_loss: {val_loss:.6f} to {model_path}")
        
        scaler_path = os.path.join(MODEL_DIR, "scaler.pkl")
        with open(scaler_path, 'wb') as f:
            pickle.dump(scaler, f)
        protocol_ohe_path = os.path.join(MODEL_DIR, "protocol_ohe.pkl")
        with open(protocol_ohe_path, 'wb') as f:
            pickle.dump(protocol_ohe, f)
        tcpflag_ohe_path = os.path.join(MODEL_DIR, "tcpflag_ohe.pkl")
        with open(tcpflag_ohe_path, 'wb') as f:
            pickle.dump(tcpflag_ohe, f)
        input_dim_path = os.path.join(MODEL_DIR, "input_dim.pkl")
        with open(input_dim_path, 'wb') as f:
            pickle.dump(input_dim, f)
        logger.info(f"Saved scaler, encoders, and input_dim to {MODEL_DIR}")
        
        logger.info(f"Training complete. Best val loss: {best_val_loss:.6f}")
        return {"message": "Training complete", "model_path": model_path}
    except Exception as e:
        logger.error(f"Error in train_model: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/analyze")
async def analyze(file: UploadFile = File(...)):
    try:
        logger.info(f"Analyzing file: {file.filename}")
        model_path = os.path.join(MODEL_DIR, "best_autoencoder.pth")
        if not os.path.exists(model_path):
            logger.error(f"Trained model not found: {model_path}")
            raise HTTPException(status_code=404, detail="Trained model not found")
        
        scaler_path = os.path.join(MODEL_DIR, "scaler.pkl")
        protocol_ohe_path = os.path.join(MODEL_DIR, "protocol_ohe.pkl")
        tcpflag_ohe_path = os.path.join(MODEL_DIR, "tcpflag_ohe.pkl")
        input_dim_path = os.path.join(MODEL_DIR, "input_dim.pkl")
        
        with open(scaler_path, 'rb') as f:
            scaler = pickle.load(f)
        with open(protocol_ohe_path, 'rb') as f:
            protocol_ohe = pickle.load(f)
        with open(tcpflag_ohe_path, 'rb') as f:
            tcpflag_ohe = pickle.load(f)
        with open(input_dim_path, 'rb') as f:
            input_dim = pickle.load(f)
        logger.info("Loaded scaler, encoders, and input_dim")
        
        model = Autoencoder(input_dim=input_dim, latent_dim=LATENT_DIM).to(DEVICE)
        model.load_state_dict(torch.load(model_path))
        model.eval()
        logger.info(f"Loaded model from {model_path}")
        
        pcap_path = os.path.join(UPLOAD_DIR, file.filename)
        with open(pcap_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)
        logger.info(f"Saved PCAPNG to {pcap_path}")
        
        packets = scapy.rdpcap(pcap_path)
        logger.info(f"Read {len(packets)} packets from {pcap_path}")
        csv_path = os.path.join(CSV_DIR, file.filename.replace(".pcapng", "_new.csv"))
        
        with open(csv_path, mode='w', newline='') as csv_file:
            writer = csv.writer(csv_file)
            writer.writerow(["No", "Time", "Source", "Destination", "Protocol", "Length", "Info"])
            for i, pkt in enumerate(packets):
                try:
                    src = pkt[0].src if hasattr(pkt[0], 'src') else ''
                    dst = pkt[0].dst if hasattr(pkt[0], 'dst') else ''
                    proto = pkt.summary().split()[0]
                    length = len(pkt)
                    info = pkt.summary()
                    writer.writerow([i+1, pkt.time, src, dst, proto, length, info])
                except Exception as e:
                    logger.warning(f"Skipped packet {i+1}: {str(e)}")
        
        logger.info(f"CSV saved to {csv_path}")
        df = pd.read_csv(csv_path)
        logger.info(f"Loaded {len(df)} rows from {csv_path}")
        df['Protocol_parsed'] = df['Info'].apply(extract_protocol)
        df['TCP_Flag'] = df['Info'].apply(extract_tcp_flag)
        df['Dst_Port'] = df['Info'].apply(extract_dst_port)
        df['DNS_Qry'] = df['Info'].apply(is_dns_query)
        df['Time'] = pd.to_numeric(df['Time'], errors='coerce')
        df = df.sort_values('Time').reset_index(drop=True)
        df['Time_delta'] = df['Time'].diff().fillna(0.0)
        df['Length'] = pd.to_numeric(df['Length'], errors='coerce').fillna(0)
        df['Src_id'] = df['Source'].astype(str).astype('category').cat.codes
        df['Dst_id'] = df['Destination'].astype(str).astype('category').cat.codes
        
        numeric_cols = ['Length', 'Time_delta', 'Dst_Port', 'DNS_Qry', 'Src_id', 'Dst_id']
        proto_matrix = protocol_ohe.transform(df[['Protocol_parsed']])
        flag_matrix = tcpflag_ohe.transform(df[['TCP_Flag']])
        X_numeric = df[numeric_cols].values.astype(float)
        X = np.hstack([X_numeric, proto_matrix, flag_matrix])
        logger.info(f"Feature matrix shape: {X.shape}")
        
        if X.shape[1] != input_dim:
            logger.error(f"Feature dimension mismatch: expected {input_dim}, got {X.shape[1]}")
            raise HTTPException(status_code=400, detail=f"Feature dimension mismatch: expected {input_dim}, got {X.shape[1]}")
        
        X_scaled = scaler.transform(X)
        X_tensor = torch.tensor(X_scaled, dtype=torch.float32).to(DEVICE)
        with torch.no_grad():
            recon = model(X_tensor).cpu().numpy()
        
        recon_error = np.mean((X_scaled - recon) ** 2, axis=1)
        mu = recon_error.mean()
        sigma = recon_error.std()
        threshold = mu + THRESHOLD_FACTOR * sigma
        logger.info(f"Reconstruction error mean={mu:.6e}, std={sigma:.6e}, threshold={threshold:.6e}")
        
        df['recon_error'] = recon_error
        df['anomaly'] = (df['recon_error'] > threshold).astype(int)
        
        anomaly_path = os.path.join(ANOMALY_DIR, file.filename.replace(".pcapng", "_anomalies.csv"))
        df.to_csv(anomaly_path, index=False)
        logger.info(f"Anomalies saved to: {anomaly_path}")
        logger.info(f"Total anomalies detected: {int(df['anomaly'].sum())} out of {len(df)}")
        
        return {"message": "Analysis complete", "anomaly_count": int(df['anomaly'].sum()), "anomaly_path": anomaly_path}
    except Exception as e:
        logger.error(f"Error in analyze: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/logs")
async def get_logs():
    try:
        log_file = 'ids.log'
        if not os.path.exists(log_file):
            logger.warning("Log file not found")
            return {"logs": ""}
        with open(log_file, 'r') as f:
            logs = f.read()
        logger.info("Fetched logs for frontend")
        return {"logs": logs}
    except Exception as e:
        logger.error(f"Error fetching logs: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))
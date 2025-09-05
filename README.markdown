# AI-Powered Intrusion Detection System

## Overview
This project implements an AI-driven Intrusion Detection System (IDS) using a FastAPI backend and a React frontend. It allows users to:
1. Upload PCAPNG files and convert them to CSV.
2. Train an autoencoder model on the CSV data.
3. Analyze new PCAPNG files for anomalies using the trained model.

The backend uses Scapy for packet processing, PyTorch for the autoencoder, and FastAPI for API endpoints. The frontend is built with React and Tailwind CSS for a user-friendly interface.

## Setup Instructions

### Backend
1. Navigate to the `backend` directory:
   ```bash
   cd backend
   ```
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Run the FastAPI server:
   ```bash
   uvicorn main:app --reload
   ```

### Frontend
1. Navigate to the `frontend` directory:
   ```bash
   cd frontend
   ```
2. Install dependencies:
   ```bash
   npm install
   ```
3. Start the React development server:
   ```bash
   npm start
   ```

### Usage
1. Open the frontend in a browser (default: `http://localhost:3000`).
2. Use the interface to:
   - Upload a PCAPNG file to convert it to CSV.
   - Train the model using the generated CSV filename.
   - Upload a new PCAPNG file to analyze for anomalies.
3. Results (CSV files with anomaly data) are stored in the `backend/anomalies` directory.

## Requirements
- **Backend**: Python 3.8+, FastAPI, Uvicorn, Scapy, Pandas, NumPy, PyTorch, Scikit-learn, Matplotlib
- **Frontend**: Node.js, npm, React, Axios, Tailwind CSS
- **System**: Ensure `tshark` is installed for Scapy to process PCAPNG files.

## Notes
- The backend runs on `http://localhost:8000`.
- Ensure the backend is running before starting the frontend.
- The system assumes PCAPNG files contain network traffic data suitable for anomaly detection.
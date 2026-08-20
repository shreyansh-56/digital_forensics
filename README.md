# Crime to Courtroom — Automotive Cybersecurity Forensics Framework

> **PES University | Digital Forensics Lab**
> Developed by Shreyansh Subham (PES1UG23AM294) 
> Supervisor: Dr. Sapna V

A full end-to-end simulation and forensic analysis framework for automotive CAN bus attacks. Simulates a remote attacker compromising a vehicle's ECUs, captures tamper-evident forensic evidence, detects intrusions using a trained ML model, and generates a court-ready forensic report — all runnable on Windows without real hardware.

This project also satisfies all **Paper 1** deliverable requirements for Vehicle Cyber Forensics research publication. Run `generate_deliverables.py` to produce the complete submission-ready `deliverables/` folder.

---

## What This Project Does

```
Attacker (Flask UI / Bluetooth) 
        ↓ injects CAN frames
CAN Bus (simulated on Windows / real vcan0 on Linux)
        ↓
┌───────────────────────────────────────┐
│  Step 2: Cryptographic Hash-Chain     │  ← tamper-evident log
│          Logger                       │
└───────────────────────────────────────┘
        ↓
┌───────────────────────────────────────┐
│  Step 3: ML Intrusion Detection       │  ← PyTorch autoencoder
│          System (IDS)                 │
└───────────────────────────────────────┘
        ↓
┌───────────────────────────────────────┐
│  Step 5: Infotainment DB + Forensic   │  ← SQLite + GPS + Bluetooth
│          Attribution Engine           │
└───────────────────────────────────────┘
        ↓
┌───────────────────────────────────────┐
│  Step 4: RAG Chatbot                  │  ← LlamaIndex + Ollama
│          (plain-English Q&A)          │
└───────────────────────────────────────┘
        ↓
   forensic_report.txt  (court-ready)
        ↓
┌───────────────────────────────────────┐
│  Paper 1 Deliverables Generator       │  ← CSV, Excel, candump logs,
│  generate_deliverables.py             │     timelines, fingerprints,
└───────────────────────────────────────┘     framework proposal
        ↓
   deliverables/  (submission-ready folder)
```

---

## Project Structure

```
crime_to_courtroom/
│
├── 1_exploit/
│   ├── flask_attack_server.py           # Linux CAN attack server
│   └── flask_attack_server_windows.py   # Windows-compatible attack server (simulation)
│
├── 2_crypto_logger/
│   └── crypto_can_logger.py             # SHA-256 hash-chain CAN frame logger
│
├── 3_ml_ids/
│   ├── generate_training_data.py        # Synthetic CAN dataset generator
│   ├── train_ids_model.py               # PyTorch autoencoder trainer
│   └── realtime_ids.py                  # Real-time anomaly detection
│
├── 4_rag_analysis/
│   └── forensic_rag_chatbot.py          # LlamaIndex + Ollama Q&A chatbot
│
├── 5_infotainment_forensics/
│   ├── populate_infotainment_db.py      # SQLite infotainment DB setup
│   ├── forensic_query_engine.py         # Attribution engine + report generator
│   └── simulate_bluetooth_attack.py    # Standalone Bluetooth attack simulator
│
├── 6_orchestrator/
│   └── full_pipeline.py                 # Runs all phases in sequence
│
├── config.py                            # Shared constants (CAN IDs, payloads, paths)
├── generate_deliverables.py             # Paper 1 deliverables generator (run this)
├── reset_forensic_data.py               # Wipe all logs and start fresh
├── requirements.txt
└── setup.sh                             # Linux setup script
│
├── data/
│   └── normal_can_traffic.csv           # Generated training dataset
│
├── database/
│   └── infotainment.db                  # SQLite infotainment head-unit database
│
├── forensic_logs/
│   ├── forensic_chain.jsonl             # Cryptographic CAN frame log
│   ├── anomaly_alerts.jsonl             # IDS + logger anomaly alerts
│   └── attack_log.jsonl                 # Flask / BT attack event log
│
├── models/
│   ├── ids_autoencoder.pth              # Trained autoencoder weights
│   ├── feature_scaler.pkl               # StandardScaler for inference
│   ├── anomaly_threshold.txt            # 95th-percentile MSE threshold
│   └── training_losses.json             # Loss curve from training
│
├── reports/
│   └── forensic_report.txt              # Final court-ready forensic report
│
└── deliverables/                        # ← Paper 1 submission folder (auto-generated)
    ├── README.md                        # Deliverable index / submission guide
    ├── attack_dataset.csv               # Deliverable 1 — structured attack dataset
    ├── attack_dataset.xlsx              # Deliverable 1 — colour-coded Excel version
    ├── candump_normal_traffic.log       # Deliverable 2 — candump-format normal traffic
    ├── candump_attack_traffic.log       # Deliverable 2 — candump-format attack traffic
    ├── attack_fingerprints.md           # Deliverable 4 — attack signature catalogue
    ├── forensic_artefact_inventory.md   # Deliverable 5 — full artefact catalogue
    ├── dataset_documentation.md         # Deliverable 6 — dataset description
    ├── forensic_framework_proposal.md   # Deliverable 7 — forensic framework proposal
    └── attack_timelines/                # Deliverable 3 — timeline report per attack
        ├── timeline_unlock_door.txt
        ├── timeline_start_engine.txt
        ├── timeline_deploy_airbags.txt
        ├── timeline_disable_brakes.txt
        └── timeline_spoof_speed.txt
```

---

## Attack Types Simulated

| Command | CAN ID | Severity | Description |
|---|---|---|---|
| `unlock_door` | 0x100 | MEDIUM | Unlock doors without key |
| `lock_door` | 0x100 | MEDIUM | Lock doors remotely |
| `start_engine` | 0x300 | HIGH | Start engine without ignition |
| `stop_engine` | 0x300 | HIGH | Force engine off while driving |
| `deploy_airbags` | 0x200 | CRITICAL | Trigger airbags without collision |
| `disable_brakes` | 0x160 | CRITICAL | Disable ABS/ESC brake system |
| `spoof_speed` | 0x0B0 | HIGH | Spoof speed sensor to max (fools ADAS) |

---

## Requirements

- Python 3.11+
- Windows 10/11 or Linux (Ubuntu 22.04+)
- No real CAN hardware needed — full simulation mode built in

### Python dependencies

```
flask
python-can
torch
scikit-learn
joblib
numpy
pandas
requests
openpyxl
llama-index-core
llama-index-embeddings-huggingface
llama-index-llms-ollama
```

Install all at once:

```cmd
pip install -r requirements.txt
```

### Optional — for the RAG chatbot (Step 4)

Install [Ollama](https://ollama.com) and pull the model:

```cmd
ollama pull phi3:mini
ollama serve
```

---

## Running on Windows (Quick Start)

### Step 1 — Run the full pipeline

This runs all phases automatically: logger → IDS → attack simulation → chain verification → database → report.

```cmd
.venv\Scripts\python.exe 6_orchestrator\full_pipeline.py --sim --no-chat
```

Takes about 30–40 seconds. Output files:
- `forensic_logs/forensic_chain.jsonl` — every CAN frame, SHA-256 chained
- `forensic_logs/anomaly_alerts.jsonl` — all IDS detections
- `reports/forensic_report.txt` — final forensic report

### Step 2 — Launch the web attack console

In a second terminal:

```cmd
.venv\Scripts\python.exe 1_exploit\flask_attack_server_windows.py
```

Open **http://127.0.0.1:5000** in your browser. Click any button to inject a simulated CAN attack frame. Each click is logged to `forensic_logs/attack_log.jsonl`.

### Step 3 — Expose via ngrok (optional)

Download [ngrok](https://ngrok.com/download) and run:

```cmd
ngrok http 5000
```

Share the generated HTTPS URL to simulate a remote attacker.

---

## Simulating a Bluetooth Attack

A dedicated script simulates a Bluetooth device connecting to the infotainment system and triggering a CAN attack through it.

```cmd
# See all available attacks
.venv\Scripts\python.exe 5_infotainment_forensics\simulate_bluetooth_attack.py --list

# Simulate with a random attacker device
.venv\Scripts\python.exe 5_infotainment_forensics\simulate_bluetooth_attack.py

# Specify the attack type
.venv\Scripts\python.exe 5_infotainment_forensics\simulate_bluetooth_attack.py --attack deploy_airbags

# Specify a custom attacker identity
.venv\Scripts\python.exe 5_infotainment_forensics\simulate_bluetooth_attack.py --attack disable_brakes --mac "DE:AD:BE:EF:00:01" --name "Evil Phone" --owner "Suspect-X"
```

Each run automatically:
1. Registers the rogue device in the infotainment database
2. Logs Bluetooth connection events with timestamps
3. Adds a CAN anomaly index entry with GPS coordinates
4. Extends the forensic hash chain
5. Regenerates `forensic_report.txt`

---

## Resetting All Forensic Data

To wipe all logs, the database, and the report and start fresh:

```cmd
# Interactive (asks for confirmation)
.venv\Scripts\python.exe reset_forensic_data.py

# Force delete without prompt
.venv\Scripts\python.exe reset_forensic_data.py --force
```

The trained ML model and training data are **not deleted**.

After reset, re-run the pipeline:

```cmd
.venv\Scripts\python.exe 6_orchestrator\full_pipeline.py --sim --no-chat
```

---

## Running on Linux (with real vcan0)

```bash
# Install CAN tools
sudo apt install can-utils

# Bring up virtual CAN interface
sudo modprobe vcan
sudo ip link add dev vcan0 type vcan
sudo ip link set up vcan0

# Install Python dependencies
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Run the full pipeline (real CAN mode)
python 6_orchestrator/full_pipeline.py

# Monitor CAN frames live
candump vcan0
```

---

## Pipeline Phases (what `full_pipeline.py` does)

| Phase | What it does |
|---|---|
| 0 — System Check | Detects vcan0 / falls back to simulation, checks PyTorch |
| 1 — Crypto Logger | Starts background thread logging all CAN frames with SHA-256 chain |
| 2 — Real-time IDS | Loads trained autoencoder, scores each frame in <1ms |
| 3 — Exploit Sim | Injects attack frames: `unlock_door → start_engine → deploy_airbags → stop_engine → spoof_speed` |
| 4 — Drain threads | Waits for logger and IDS to flush all frames |
| 5 — Chain Verify | Re-computes every hash to confirm log was not tampered |
| 6 — Infotainment DB | Builds SQLite database with Bluetooth, GPS, and event data |
| 7 — Attribution | Correlates CAN anomalies with Bluetooth + GPS, generates report |
| 8 — RAG Chatbot | (Optional) LlamaIndex Q&A over the forensic evidence |

---

## Forensic Report

The report at `reports/forensic_report.txt` is generated at the end of Phase 7 and contains:

1. **Vehicle Under Investigation** — VIN, plate, model
2. **CAN Bus Anomaly Summary** — every flagged frame with CAN ID, payload, severity, GPS location
3. **ML IDS Alert Log** — reconstruction error scores and confidence bars
4. **Bluetooth Device Attribution** — which device was connected during the attack window
5. **GPS Location Evidence** — exact coordinates and landmark for each attack
6. **Infotainment Event Timeline** — chronological log of all events ±5 min of attack
7. **Chain of Custody** — SHA-256 hash chain integrity statement
8. **Forensic Conclusion** — attributed suspect device and MAC address

The report updates every time you run the pipeline or a Bluetooth attack simulation.

---

## Paper 1 Deliverables

The `deliverables/` folder contains all seven formal deliverables required for the Vehicle Cyber Forensics research paper submission. Generate them with:

```cmd
.venv\Scripts\python.exe generate_deliverables.py
```

This reads your existing forensic logs and produces a complete, submission-ready folder. Re-run it any time after new attack sessions to refresh the data.

| # | Deliverable | File(s) |
|---|---|---|
| 1 | **Attack Dataset** — 14 records with Attack ID, type, timestamp, source IP, CAN ID, payload, duration, target subsystem | `attack_dataset.csv`, `attack_dataset.xlsx` |
| 2 | **CAN Traffic Collection** — labelled normal and attack captures in candump format | `candump_normal_traffic.log`, `candump_attack_traffic.log` |
| 3 | **Attack Timeline Reconstruction** — step-by-step event sequence per attack (attacker → CAN → ECU → detection → recovery) | `attack_timelines/*.txt` |
| 4 | **Attack Fingerprinting** — CAN ID, payload magic bytes, frequency, behavioral indicators and detection method per attack | `attack_fingerprints.md` |
| 5 | **Forensic Artefact Identification** — 12-artefact inventory with file paths, formats, and forensic value for each | `forensic_artefact_inventory.md` |
| 6 | **Dataset Documentation** — row counts, session counts, collection methodology, file schema | `dataset_documentation.md` |
| 7 | **Forensic Framework Proposal** — 5-layer framework for attribution, timeline reconstruction, incident investigation, and evidence preservation | `forensic_framework_proposal.md` |

---

## Customising the Scenario

### Change the suspect device or attack timestamp

Edit `5_infotainment_forensics/populate_infotainment_db.py`:

```python
# Change the date and time of the attack scenario
ATTACK_DATETIME = datetime(2025, 7, 14, 14, 21, 46)

# Change the primary suspect device details
SUSPECT_DEVICE = {
    "name":  "OnePlus 11R",
    "mac":   "AA:BB:CC:DD:EE:FF",
    "owner": "Suspect-Alpha",
    "phone": "+91-98XXXXXXXX",
}
```

Then rebuild the database:

```cmd
.venv\Scripts\python.exe 5_infotainment_forensics\populate_infotainment_db.py
.venv\Scripts\python.exe 5_infotainment_forensics\forensic_query_engine.py
```

### Add a new CAN attack type

Edit `config.py` and add entries to all three dictionaries:

```python
ATTACK_IDS["NEW_ECU"]        = 0x400
ATTACK_PAYLOADS["new_attack"] = bytes([0xAA, 0xBB, ...])
ATTACK_DESCRIPTIONS["new_attack"] = "Description of the attack."
```

---

## Key Design Decisions

**Why a hash chain for logging?**
Each CAN frame's log entry contains `SHA256(prev_hash + timestamp + can_id + data)`. If any entry is modified after the fact, every subsequent hash breaks — making tampering mathematically detectable in court.

**Why an autoencoder for anomaly detection?**
The IDS is trained only on normal CAN traffic (unsupervised). It learns to reconstruct normal frames with low error. Attack frames have high reconstruction error because they fall outside the normal distribution — no labelled attack data required for training.

**Why SQLite for infotainment?**
Real vehicle infotainment head-units store Bluetooth pairing history, GPS tracks, and event logs in structured databases. SQLite mirrors this accurately and is lightweight for simulation.

---

## Tech Stack

| Component | Technology |
|---|---|
| CAN simulation | python-can (simulation bustype) |
| Attack server | Flask 3.x |
| Forensic logging | SHA-256 hash chain (JSONL) |
| Intrusion detection | PyTorch autoencoder |
| Feature scaling | scikit-learn StandardScaler |
| Infotainment DB | SQLite 3 |
| RAG chatbot | LlamaIndex + Ollama phi3:mini |
| Embeddings | BAAI/bge-small-en-v1.5 |
| Tunnel | ngrok |
| Deliverables export | Python stdlib + openpyxl |

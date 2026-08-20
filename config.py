"""
===========================================================================
 Crime-to-Courtroom Automotive Cybersecurity Framework
 config.py  –  Shared constants used by every pipeline module
===========================================================================
 Author : Shreyansh Subham | PES University | Digital Forensics Lab
 Project: CAN-Bus Forensics Framework  (vcan0 + Flask + PyTorch + LlamaIndex)
===========================================================================
"""
from pathlib import Path

# ─── Directory Layout ─────────────────────────────────────────────────────────
BASE_DIR   = Path(__file__).parent
LOGS_DIR   = BASE_DIR / "forensic_logs"
MODELS_DIR = BASE_DIR / "models"
DATA_DIR   = BASE_DIR / "data"
REPORTS_DIR= BASE_DIR / "reports"
DB_DIR     = BASE_DIR / "database"

for _d in [LOGS_DIR, MODELS_DIR, DATA_DIR, REPORTS_DIR, DB_DIR]:
    _d.mkdir(parents=True, exist_ok=True)

# ─── CAN Interface ────────────────────────────────────────────────────────────
CAN_INTERFACE  = "vcan0"
CAN_BUSTYPE    = "socketcan"
# Set True to generate synthetic CAN frames without a real vcan0 interface
SIMULATION_MODE = False

# ─── CAN Message Identifier Registry ─────────────────────────────────────────
#  Normal operational traffic
NORMAL_IDS = {
    "ENGINE_RPM":      0x0C0,
    "VEHICLE_SPEED":   0x0B0,
    "THROTTLE":        0x0D0,
    "BRAKE_PRESSURE":  0x0E0,
    "STEERING_ANGLE":  0x0F0,
    "TRANSMISSION":    0x0A0,
    "CLIMATE_CTRL":    0x110,
    "INFOTAINMENT":    0x120,
    "BATTERY_VOLTAGE": 0x130,
    "FUEL_LEVEL":      0x140,
}

#  Attack / anomaly traffic
ATTACK_IDS = {
    "DOOR_CONTROL":    0x100,
    "AIRBAG_CONTROL":  0x200,
    "ENGINE_REMOTE":   0x300,
    "ALARM_CONTROL":   0x150,
    "LIGHTS_CONTROL":  0x160,
    "SPEED_SENSOR":    0x0B0,   # ← NEW: same CAN ID as normal VEHICLE_SPEED
}

#  Authoritative payloads injected by the exploit server
ATTACK_PAYLOADS = {
    "unlock_door":    bytes([0xFF, 0xAA, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]),
    "lock_door":      bytes([0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]),
    "deploy_airbags": bytes([0xDE, 0xAD, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x02]),
    "start_engine":   bytes([0x01, 0xC0, 0xFF, 0xEE, 0x00, 0x00, 0x00, 0x03]),
    "stop_engine":    bytes([0x00, 0x00, 0xFF, 0xEE, 0x00, 0x00, 0x00, 0x03]),
    "disable_brakes": bytes([0xBB, 0xAD, 0xC0, 0xDE, 0x00, 0x00, 0x00, 0x04]),
    # NEW: spoofs vehicle speed to 0xFF 0xFF (≈ 255 km/h) to fool ADAS/cruise control
    "spoof_speed":    bytes([0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05]),
}

# Human-readable description for each attack (used in reports)
ATTACK_DESCRIPTIONS = {
    "unlock_door":    "Unauthorized door-unlock command injected via remote CAN access.",
    "lock_door":      "Remote door-lock command sent by unauthenticated actor.",
    "deploy_airbags": "CRITICAL — Remote airbag deployment attempted; life-safety risk.",
    "start_engine":   "Remote engine-start command injected without key authorisation.",
    "stop_engine":    "Engine forced off via remote CAN packet — potential road hazard.",
    "disable_brakes": "CRITICAL — Brake-disable command injected; imminent crash risk.",
    "spoof_speed":    "HIGH — Vehicle speed sensor spoofed to max value; corrupts ADAS/cruise control.",
}

# ─── IDS / ML Configuration ───────────────────────────────────────────────────
MODEL_INPUT_DIM              = 10   # norm(CAN_ID) + norm(DLC) + 8×norm(bytes)
ANOMALY_THRESHOLD_PERCENTILE = 95   # percentile of training errors → threshold
TRAINING_SAMPLES_NORMAL      = 15_000
TRAINING_SAMPLES_ATTACK      = 1_500

# ─── File Paths ───────────────────────────────────────────────────────────────
CRYPTO_LOG_FILE   = LOGS_DIR   / "forensic_chain.jsonl"
ANOMALY_LOG_FILE  = LOGS_DIR   / "anomaly_alerts.jsonl"
TRAINING_CSV      = DATA_DIR   / "normal_can_traffic.csv"
MODEL_FILE        = MODELS_DIR / "ids_autoencoder.pth"
SCALER_FILE       = MODELS_DIR / "feature_scaler.pkl"
THRESHOLD_FILE    = MODELS_DIR / "anomaly_threshold.txt"
INFOTAINMENT_DB   = DB_DIR     / "infotainment.db"
FINAL_REPORT      = REPORTS_DIR / "forensic_report.txt"

# ─── Flask Server ─────────────────────────────────────────────────────────────
FLASK_HOST       = "0.0.0.0"
FLASK_PORT       = 5000
FLASK_SECRET_KEY = "automotive_forensics_2025_pes_university"

# ─── RAG / LLM Configuration ──────────────────────────────────────────────────
OLLAMA_MODEL    = "phi3:mini"             # pull with: ollama pull phi3:mini
OLLAMA_BASE_URL = "http://localhost:11434"
EMBED_MODEL     = "BAAI/bge-small-en-v1.5"  # downloaded automatically

print("[CONFIG] ✓ Framework directories ready. All modules may import config.")
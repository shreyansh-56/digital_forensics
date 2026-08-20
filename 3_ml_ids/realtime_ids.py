"""
===========================================================================
 STEP 3c — REAL-TIME CAN BUS IDS MONITOR
 step3c_realtime_ids.py
===========================================================================
 Loads the trained autoencoder and streams live CAN frames through it.
 Each frame is scored in < 1 ms (CPU). Frames whose reconstruction error
 exceeds the saved threshold are written to forensic_logs/anomaly_alerts.jsonl.

 Depends on:
   models/ids_autoencoder.pth     (step3b output)
   models/feature_scaler.pkl      (step3b output)
   models/anomaly_threshold.txt   (step3b output)

 Run alongside the crypto-logger and exploit server:
   python step3c_realtime_ids.py
===========================================================================
"""

import sys
import json
import time
import signal
import threading
import datetime
import random
import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
import joblib

sys.path.insert(0, str(__import__("pathlib").Path(__file__).parent.parent))
from config import (
    CAN_INTERFACE, CAN_BUSTYPE, SIMULATION_MODE,
    NORMAL_IDS, ATTACK_IDS, ATTACK_PAYLOADS,
    MODEL_FILE, SCALER_FILE, THRESHOLD_FILE,
    ANOMALY_LOG_FILE, MODEL_INPUT_DIM,
)

# ── optional CAN import ───────────────────────────────────────────────────────
try:
    import can
    CAN_AVAILABLE = True
except ImportError:
    CAN_AVAILABLE = False

DEVICE   = torch.device("cpu")    # IDS must be low-latency; keep on CPU
_running = True


# ════════════════════════════════════════════════════════════════════════════════
#  LOAD THE AUTOENCODER  (must match step3b architecture exactly)
# ════════════════════════════════════════════════════════════════════════════════

class CANAutoencoder(nn.Module):
    def __init__(self, input_dim: int = MODEL_INPUT_DIM):
        super().__init__()
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 16), nn.BatchNorm1d(16), nn.ReLU(),
            nn.Linear(16, 8),          nn.BatchNorm1d(8),  nn.ReLU(),
            nn.Linear(8, 4),           nn.ReLU(),
        )
        self.decoder = nn.Sequential(
            nn.Linear(4, 8),  nn.BatchNorm1d(8),  nn.ReLU(),
            nn.Linear(8, 16), nn.BatchNorm1d(16), nn.ReLU(),
            nn.Linear(16, input_dim), nn.Sigmoid(),
        )

    def forward(self, x):
        return self.decoder(self.encoder(x))


def _load_model() -> tuple:
    """Return (model, scaler, threshold). Raises if any artefact missing."""
    for path in [MODEL_FILE, SCALER_FILE, THRESHOLD_FILE]:
        if not path.exists():
            raise FileNotFoundError(
                f"Missing artefact: {path}\n"
                "Run step3b_train_ids_model.py first.")

    model = CANAutoencoder(MODEL_INPUT_DIM)
    model.load_state_dict(torch.load(MODEL_FILE, map_location=DEVICE))
    model.to(DEVICE).eval()

    scaler    = joblib.load(SCALER_FILE)
    threshold = float(THRESHOLD_FILE.read_text().strip())

    print(f"[IDS] ✓ Model loaded | threshold = {threshold:.6f}")
    return model, scaler, threshold


# ════════════════════════════════════════════════════════════════════════════════
#  FEATURE EXTRACTION  (must match step3a exactly)
# ════════════════════════════════════════════════════════════════════════════════

def _frame_to_tensor(can_id: int, dlc: int,
                      data: bytes,
                      scaler, model: CANAutoencoder) -> tuple:
    """
    Convert a raw CAN frame → scaled tensor → (tensor, recon_error).
    Returns (tensor, reconstruction_error_float).
    """
    padded   = list(data[:dlc]) + [0] * max(0, 8 - dlc)
    raw_feat = np.array(
        [can_id / 0x7FF, dlc / 8] + [b / 255 for b in padded[:8]],
        dtype=np.float32
    ).reshape(1, -1)

    # Apply the same scaler + clamp + normalise as training
    scaled = scaler.transform(raw_feat).astype(np.float32)
    scaled = np.clip(scaled, -3, 3)
    scaled = (scaled + 3) / 6.0

    t = torch.tensor(scaled).to(DEVICE)
    with torch.no_grad():
        recon = model(t)
        error = F.mse_loss(recon, t).item()

    return t, error


# ════════════════════════════════════════════════════════════════════════════════
#  ANOMALY WRITER
# ════════════════════════════════════════════════════════════════════════════════

def _write_ids_alert(can_id: int, dlc: int, data: bytes,
                      error: float, threshold: float,
                      confidence: float) -> None:
    """Append an IDS anomaly alert to the shared anomaly log."""
    ts = datetime.datetime.utcnow().isoformat() + "Z"
    alert = {
        "type":               "IDS_ALERT",
        "timestamp":          ts,
        "can_id":             f"0x{can_id:03X}",
        "dlc":                dlc,
        "data_hex":           data[:dlc].hex().upper(),
        "reconstruction_mse": round(error, 8),
        "threshold":          round(threshold, 8),
        "confidence_pct":     round(confidence * 100, 2),
        "severity":           "HIGH" if confidence > 0.80 else "MEDIUM",
    }
    with open(ANOMALY_LOG_FILE, "a") as f:
        f.write(json.dumps(alert) + "\n")

    ts_short = ts[11:19]
    bar_len  = int(confidence * 20)
    bar      = "█" * bar_len + "░" * (20 - bar_len)
    print(f"[IDS] 🔴 ANOMALY @ {ts_short} | "
          f"ID=0x{can_id:03X} | MSE={error:.5f} | "
          f"Conf=[{bar}] {confidence*100:.1f}%")


# ════════════════════════════════════════════════════════════════════════════════
#  REAL INTERFACE LISTENER
# ════════════════════════════════════════════════════════════════════════════════

def _process(can_id: int, dlc: int, data: bytes,
              model, scaler, threshold: float,
              frame_count: list) -> None:
    _t, error = _frame_to_tensor(can_id, dlc, data, scaler, model)
    frame_count[0] += 1

    if error > threshold:
        # Confidence: how far above threshold as fraction of max observed error
        confidence = min((error - threshold) / (threshold * 2 + 1e-9), 1.0)
        _write_ids_alert(can_id, dlc, data, error, threshold, confidence)
    elif frame_count[0] % 200 == 0:
        print(f"[IDS]    normal | frame #{frame_count[0]:06d} | "
              f"ID=0x{can_id:03X} | MSE={error:.5f}")


def _listen_real(model, scaler, threshold):
    bus          = can.interface.Bus(channel=CAN_INTERFACE, bustype=CAN_BUSTYPE)
    frame_count  = [0]
    print(f"[IDS] Listening on {CAN_INTERFACE} …\n")
    try:
        while _running:
            msg = bus.recv(timeout=0.5)
            if msg:
                _process(msg.arbitration_id, msg.dlc,
                         bytes(msg.data), model, scaler, threshold,
                         frame_count)
    finally:
        bus.shutdown()


# ════════════════════════════════════════════════════════════════════════════════
#  SIMULATION LISTENER
# ════════════════════════════════════════════════════════════════════════════════

def _listen_simulation(model, scaler, threshold):
    """Inject a synthetic attack every ~15 normal frames."""
    frame_count  = [0]
    normal_ids   = list(NORMAL_IDS.values())
    attack_sched = [
        (15,  ATTACK_IDS["DOOR_CONTROL"],   ATTACK_PAYLOADS["unlock_door"]),
        (30,  ATTACK_IDS["ENGINE_REMOTE"],  ATTACK_PAYLOADS["start_engine"]),
        (45,  ATTACK_IDS["AIRBAG_CONTROL"], ATTACK_PAYLOADS["deploy_airbags"]),
        (60,  ATTACK_IDS["ENGINE_REMOTE"],  ATTACK_PAYLOADS["stop_engine"]),
    ]
    tick = 0
    attack_set = {s[0]: (s[1], s[2]) for s in attack_sched}

    while _running and tick < 80:
        if tick in attack_set:
            atk_id, atk_payload = attack_set[tick]
            print(f"\n[IDS-SIM] ⚡ Injecting ATTACK at tick={tick} …")
            _process(atk_id, len(atk_payload), atk_payload,
                     model, scaler, threshold, frame_count)

        # 3 normal frames
        for _ in range(3):
            nid  = random.choice(normal_ids)
            ndlc = random.randint(2, 8)
            ndat = bytes([random.randint(0, 220) for _ in range(ndlc)])
            _process(nid, ndlc, ndat, model, scaler, threshold, frame_count)

        time.sleep(0.2)
        tick += 1

    print(f"\n[IDS] Simulation finished — {frame_count[0]} frames processed.")


# ════════════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ════════════════════════════════════════════════════════════════════════════════

def _sig_handler(sig, frame):
    global _running
    _running = False
    print("\n[IDS] Stopping …")


if __name__ == "__main__":
    signal.signal(signal.SIGINT,  _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    print("=" * 65)
    print(" STEP 3c — Real-time CAN Bus IDS Monitor")
    print(f" Interface  : {CAN_INTERFACE}")
    print(f" Alert log  : {ANOMALY_LOG_FILE}")
    print("=" * 65)

    model, scaler, threshold = _load_model()

    if SIMULATION_MODE or not CAN_AVAILABLE:
        _listen_simulation(model, scaler, threshold)
    else:
        _listen_real(model, scaler, threshold)
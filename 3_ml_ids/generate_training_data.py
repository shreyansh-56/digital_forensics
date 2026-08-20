"""
===========================================================================
 STEP 3a — SYNTHETIC CAN TRAINING DATA GENERATOR
 step3a_generate_training_data.py
===========================================================================
 Generates a labelled CSV dataset that mimics realistic CAN bus traffic.
 Normal frames follow statistical distributions based on published CAN
 dataset studies (e.g., OTIDS / SURVIVAL datasets).
 Attack frames use the actual payloads from config.py.

 Features (10 columns):
   can_id_norm   – CAN arbitration ID normalised to [0, 1]  (÷ 0x7FF)
   dlc_norm      – Data Length Code normalised to [0, 1]    (÷ 8)
   byte_0..7     – Each data byte normalised to [0, 1]      (÷ 255)
   label         – 0 = normal, 1 = attack  (not used to train autoencoder,
                                             used only for evaluation)

 Output: data/normal_can_traffic.csv
===========================================================================
"""

import sys
import random
import csv
import numpy as np

sys.path.insert(0, str(__import__("pathlib").Path(__file__).parent.parent))
from config import (
    NORMAL_IDS, ATTACK_IDS, ATTACK_PAYLOADS,
    TRAINING_CSV, TRAINING_SAMPLES_NORMAL, TRAINING_SAMPLES_ATTACK,
)

random.seed(42)
np.random.seed(42)


# ════════════════════════════════════════════════════════════════════════════════
#  PER-ECU DATA GENERATORS
#  Each function returns (can_id, dlc, data_bytes) mimicking a real sensor.
# ════════════════════════════════════════════════════════════════════════════════

def _gen_engine_rpm() -> tuple:
    can_id = NORMAL_IDS["ENGINE_RPM"]         # 0x0C0
    rpm    = int(np.random.normal(2200, 600))  # idle ~ 800, driving ~ 2000
    rpm    = max(700, min(7500, rpm))
    # CAN encodes RPM as uint16 in bytes 0-1, constant in bytes 2-7
    data   = [rpm >> 8, rpm & 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]
    return can_id, 8, data


def _gen_vehicle_speed() -> tuple:
    can_id = NORMAL_IDS["VEHICLE_SPEED"]      # 0x0B0
    speed  = int(np.random.normal(60, 25))     # km/h
    speed  = max(0, min(180, speed))
    # Speed in 0.1 km/h resolution → speed*10 as uint16
    enc    = speed * 10
    data   = [enc >> 8, enc & 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
    return can_id, 4, data


def _gen_throttle() -> tuple:
    can_id = NORMAL_IDS["THROTTLE"]           # 0x0D0
    pos    = int(np.random.exponential(20))    # mostly light throttle
    pos    = max(0, min(100, pos))
    data   = [pos, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
    return can_id, 2, data


def _gen_brake() -> tuple:
    can_id = NORMAL_IDS["BRAKE_PRESSURE"]     # 0x0E0
    # Brake is applied only ~10 % of time
    pressed = np.random.random() < 0.10
    pressure = int(np.random.uniform(30, 90)) if pressed else 0
    data     = [pressure, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
    return can_id, 2, data


def _gen_steering() -> tuple:
    can_id = NORMAL_IDS["STEERING_ANGLE"]     # 0x0F0
    # angle in [-540, +540] encoded as int16 in 0.1° resolution
    angle  = np.random.normal(0, 15)           # mostly near-centre
    angle  = max(-540, min(540, angle))
    enc    = int(angle * 10) & 0xFFFF           # two's complement uint16
    data   = [enc >> 8, enc & 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
    return can_id, 4, data


def _gen_transmission() -> tuple:
    can_id = NORMAL_IDS["TRANSMISSION"]       # 0x0A0
    # 0=P 1=R 2=N 3=D  — mostly in Drive
    gear   = np.random.choice([0, 1, 2, 3], p=[0.05, 0.05, 0.05, 0.85])
    data   = [gear, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
    return can_id, 2, data


def _gen_generic(can_id: int) -> tuple:
    dlc  = random.choice([2, 4, 6, 8])
    data = [random.randint(0, 220) for _ in range(dlc)] + [0] * (8 - dlc)
    return can_id, dlc, data


_GENERATORS = [
    _gen_engine_rpm,
    _gen_vehicle_speed,
    _gen_throttle,
    _gen_brake,
    _gen_steering,
    _gen_transmission,
    lambda: _gen_generic(NORMAL_IDS["CLIMATE_CTRL"]),
    lambda: _gen_generic(NORMAL_IDS["INFOTAINMENT"]),
    lambda: _gen_generic(NORMAL_IDS["BATTERY_VOLTAGE"]),
    lambda: _gen_generic(NORMAL_IDS["FUEL_LEVEL"]),
]


# ════════════════════════════════════════════════════════════════════════════════
#  FEATURE EXTRACTOR
# ════════════════════════════════════════════════════════════════════════════════

def frame_to_features(can_id: int, dlc: int,
                        data: list, label: int) -> list:
    """Convert a raw CAN frame to a normalised feature row + label."""
    padded = (data + [0] * 8)[:8]   # always exactly 8 bytes
    return [
        can_id / 0x7FF,             # can_id_norm
        dlc    / 8,                 # dlc_norm
        *[b / 255 for b in padded], # byte_0 … byte_7
        label,                      # 0 = normal, 1 = attack
    ]


# ════════════════════════════════════════════════════════════════════════════════
#  MAIN  —  generate and save the dataset
# ════════════════════════════════════════════════════════════════════════════════

def generate_dataset() -> None:
    print("=" * 65)
    print(" STEP 3a — CAN Training Data Generator")
    print(f" Normal samples : {TRAINING_SAMPLES_NORMAL}")
    print(f" Attack samples : {TRAINING_SAMPLES_ATTACK}")
    print(f" Output         : {TRAINING_CSV}")
    print("=" * 65)

    rows = []

    # ── normal traffic ────────────────────────────────────────────────────
    print("[DATA-GEN] Generating normal CAN traffic …", end=" ", flush=True)
    for _ in range(TRAINING_SAMPLES_NORMAL):
        gen = random.choice(_GENERATORS)
        can_id, dlc, data = gen()
        rows.append(frame_to_features(can_id, dlc, data, label=0))
    print("done.")

    # ── attack / anomaly traffic ──────────────────────────────────────────
    print("[DATA-GEN] Generating attack CAN frames …", end=" ", flush=True)
    attack_ids    = list(ATTACK_IDS.values())
    attack_payloads = list(ATTACK_PAYLOADS.values())

    for _ in range(TRAINING_SAMPLES_ATTACK):
        # Mix: 60 % known payloads, 40 % random bytes at attack IDs
        if random.random() < 0.60:
            payload = random.choice(attack_payloads)
            can_id  = random.choice(attack_ids)
            data    = list(payload)
            dlc     = len(payload)
        else:
            can_id  = random.choice(attack_ids)
            dlc     = random.randint(4, 8)
            data    = [random.randint(0, 255) for _ in range(dlc)]
        rows.append(frame_to_features(can_id, dlc, data, label=1))
    print("done.")

    # ── shuffle and save ──────────────────────────────────────────────────
    random.shuffle(rows)
    header = (["can_id_norm", "dlc_norm"] +
              [f"byte_{i}" for i in range(8)] +
              ["label"])

    with open(TRAINING_CSV, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(header)
        writer.writerows(rows)

    total  = len(rows)
    n_norm = sum(1 for r in rows if r[-1] == 0)
    n_atk  = sum(1 for r in rows if r[-1] == 1)
    print(f"\n[DATA-GEN] ✓ Saved {total} rows "
          f"({n_norm} normal / {n_atk} attack) → {TRAINING_CSV}")


if __name__ == "__main__":
    generate_dataset()
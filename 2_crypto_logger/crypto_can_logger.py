"""
===========================================================================
 STEP 2 — CRYPTOGRAPHIC HASH-CHAIN CAN LOGGER
 step2_crypto_logger.py
===========================================================================
 Listens to vcan0 and writes EVERY frame to an append-only JSON-Lines ledger.
 Each entry is linked to the previous via SHA-256, forming an immutable
 blockchain-style chain — any post-hoc tampering breaks the chain integrity.

 Chain structure (inspired by blockchain):
   Entry[0]  hash = SHA256("GENESIS"  || timestamp || can_id || data)
   Entry[n]  hash = SHA256(Entry[n-1].hash || timestamp || can_id || data)

 Verification:
   Re-compute every hash from scratch; if any mismatch → evidence tampered.

 Run alongside the exploit server:
   python step2_crypto_logger.py

 Output: forensic_logs/forensic_chain.jsonl
===========================================================================
"""

import sys
import json
import hashlib
import datetime
import threading
import signal
import time
import random

sys.path.insert(0, str(__import__("pathlib").Path(__file__).parent.parent))
from config import (
    CAN_INTERFACE, CAN_BUSTYPE, SIMULATION_MODE,
    NORMAL_IDS, ATTACK_IDS, ATTACK_PAYLOADS,
    CRYPTO_LOG_FILE, ANOMALY_LOG_FILE,
)

# ── optional python-can import ────────────────────────────────────────────────
try:
    import can
    CAN_AVAILABLE = True
except ImportError:
    CAN_AVAILABLE = False
    print("[WARN] python-can not found — running in simulation mode.")

# ── globals ───────────────────────────────────────────────────────────────────
_chain_lock  = threading.Lock()
_entry_count = 0
_prev_hash   = "GENESIS"
_running     = True


# ════════════════════════════════════════════════════════════════════════════════
#  HASH CHAIN LOGIC
# ════════════════════════════════════════════════════════════════════════════════

def _compute_entry_hash(prev_hash: str, timestamp: str,
                         can_id: int, data_hex: str) -> str:
    """
    Deterministic SHA-256 over (prev_hash + timestamp + can_id + data).
    This ties each entry cryptographically to the one before it.
    """
    raw = f"{prev_hash}{timestamp}{can_id:03X}{data_hex}"
    return hashlib.sha256(raw.encode()).hexdigest()


def _write_entry(seq: int, timestamp: str, can_id: int,
                  dlc: int, data_hex: str, entry_hash: str,
                  is_flagged: bool = False, flag_reason: str = "") -> None:
    """Append one JSON-Lines entry to the forensic ledger."""
    entry = {
        "seq":          seq,
        "timestamp":    timestamp,
        "can_id":       f"0x{can_id:03X}",
        "dlc":          dlc,
        "data_hex":     data_hex,
        "entry_hash":   entry_hash,
        # Flags help the RAG module quickly find anomalous frames
        "flagged":      is_flagged,
        "flag_reason":  flag_reason,
    }
    with open(CRYPTO_LOG_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")


# ════════════════════════════════════════════════════════════════════════════════
#  FRAME PROCESSOR
# ════════════════════════════════════════════════════════════════════════════════

_ALL_ATTACK_IDS = set(ATTACK_IDS.values())

def _process_frame(can_id: int, dlc: int, data: bytes) -> None:
    """Hash, classify, and persist one CAN frame."""
    global _entry_count, _prev_hash

    timestamp = datetime.datetime.utcnow().isoformat() + "Z"
    data_hex  = data[:dlc].hex().upper()

    # ── determine if this frame is a known attack ──────────────────────────
    is_flagged  = can_id in _ALL_ATTACK_IDS
    flag_reason = ""
    if is_flagged:
        # Match against known payloads
        for name, payload in ATTACK_PAYLOADS.items():
            if data[:dlc] == payload[:dlc]:
                flag_reason = f"KNOWN_ATTACK:{name}"
                break
        if not flag_reason:
            flag_reason = "SUSPICIOUS_CAN_ID"

    with _chain_lock:
        entry_hash   = _compute_entry_hash(_prev_hash, timestamp, can_id, data_hex)
        _prev_hash   = entry_hash
        seq          = _entry_count
        _entry_count += 1

    _write_entry(seq, timestamp, can_id, dlc, data_hex, entry_hash,
                 is_flagged, flag_reason)

    # ── real-time console output ───────────────────────────────────────────
    prefix = "🔴 ATTACK" if is_flagged else "   normal"
    print(f"[{seq:06d}] {prefix} | {timestamp[11:19]} | "
          f"ID=0x{can_id:03X} | DLC={dlc} | DATA={data_hex[:16]:16s} | "
          f"HASH=…{entry_hash[-8:]}")

    if is_flagged:
        _write_anomaly_alert(seq, timestamp, can_id, dlc, data_hex,
                             entry_hash, flag_reason)


def _write_anomaly_alert(seq, timestamp, can_id, dlc, data_hex,
                          entry_hash, flag_reason):
    """Write a separate alert entry (consumed by the IDS and RAG modules)."""
    alert = {
        "type":        "CRYPTO_LOGGER_ALERT",
        "seq":         seq,
        "timestamp":   timestamp,
        "can_id":      f"0x{can_id:03X}",
        "dlc":         dlc,
        "data_hex":    data_hex,
        "flag_reason": flag_reason,
        "entry_hash":  entry_hash,
        "severity":    _severity(flag_reason),
    }
    with open(ANOMALY_LOG_FILE, "a") as f:
        f.write(json.dumps(alert) + "\n")
    print(f"  ⚠  ALERT WRITTEN: {flag_reason} @ {timestamp}")


def _severity(flag_reason: str) -> str:
    critical = {"KNOWN_ATTACK:deploy_airbags", "KNOWN_ATTACK:disable_brakes"}
    high     = {"KNOWN_ATTACK:stop_engine",   "KNOWN_ATTACK:start_engine"}
    if flag_reason in critical: return "CRITICAL"
    if flag_reason in high:     return "HIGH"
    return "MEDIUM"


# ════════════════════════════════════════════════════════════════════════════════
#  LISTENERS
# ════════════════════════════════════════════════════════════════════════════════

def _listen_real() -> None:
    """Block and listen to the real vcan0 interface."""
    print(f"[LOGGER] Connecting to {CAN_INTERFACE} ({CAN_BUSTYPE}) …")
    bus = can.interface.Bus(channel=CAN_INTERFACE, bustype=CAN_BUSTYPE)
    print("[LOGGER] Listening — press Ctrl+C to stop.\n")
    try:
        while _running:
            msg = bus.recv(timeout=0.5)
            if msg:
                _process_frame(msg.arbitration_id, msg.dlc, bytes(msg.data))
    finally:
        bus.shutdown()
        print("[LOGGER] Bus shut down.")


def _listen_simulation() -> None:
    """Generate synthetic CAN frames to demonstrate the logger."""
    print("[LOGGER] SIMULATION MODE — generating synthetic CAN traffic …\n")
    normal_ids = list(NORMAL_IDS.values())
    attack_seq = [(
        10, ATTACK_IDS["DOOR_CONTROL"],   ATTACK_PAYLOADS["unlock_door"]),
        (18, ATTACK_IDS["ENGINE_REMOTE"],  ATTACK_PAYLOADS["start_engine"]),
        (25, ATTACK_IDS["AIRBAG_CONTROL"], ATTACK_PAYLOADS["deploy_airbags"]),
    ]
    attack_idx = 0

    for tick in range(40):
        if not _running:
            break

        # Inject an attack frame at scheduled ticks
        if attack_idx < len(attack_seq):
            at_tick, atk_id, atk_payload = attack_seq[attack_idx]
            if tick == at_tick:
                _process_frame(atk_id, len(atk_payload), atk_payload)
                attack_idx += 1

        # Generate 3–5 normal frames per tick
        for _ in range(random.randint(3, 5)):
            nid  = random.choice(normal_ids)
            ndlc = random.randint(2, 8)
            ndat = bytes([random.randint(0, 255) for _ in range(ndlc)])
            _process_frame(nid, ndlc, ndat)

        time.sleep(0.3)

    print("\n[LOGGER] Simulation complete.")


# ════════════════════════════════════════════════════════════════════════════════
#  CHAIN VERIFIER  (called externally or at shutdown)
# ════════════════════════════════════════════════════════════════════════════════

def verify_chain(log_path=None) -> dict:
    """
    Re-read the forensic_chain.jsonl file and re-compute every hash.
    Returns { 'valid': bool, 'total': int, 'first_broken': int | None }
    """
    log_path = log_path or CRYPTO_LOG_FILE
    prev     = "GENESIS"
    total    = 0
    broken   = None

    try:
        with open(log_path) as f:
            for line in f:
                entry     = json.loads(line)
                seq       = entry["seq"]
                ts        = entry["timestamp"]
                can_id_i  = int(entry["can_id"], 16)
                data_hex  = entry["data_hex"]
                stored    = entry["entry_hash"]

                expected  = _compute_entry_hash(prev, ts, can_id_i, data_hex)
                if expected != stored:
                    broken = seq
                    print(f"[VERIFY] ✗ CHAIN BROKEN at seq={seq}! "
                          f"Expected …{expected[-8:]} but got …{stored[-8:]}")
                    break
                prev  = stored
                total += 1
    except FileNotFoundError:
        return {"valid": False, "total": 0, "first_broken": None,
                "error": "Log file not found"}

    if broken is None:
        print(f"[VERIFY] ✓ Chain INTACT — {total} entries verified.")
    return {"valid": broken is None, "total": total, "first_broken": broken}


# ════════════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ════════════════════════════════════════════════════════════════════════════════

def _graceful_exit(sig, frame):
    global _running
    _running = False
    print("\n[LOGGER] Shutdown requested …")


if __name__ == "__main__":
    signal.signal(signal.SIGINT,  _graceful_exit)
    signal.signal(signal.SIGTERM, _graceful_exit)

    print("=" * 65)
    print(" STEP 2 — Cryptographic Hash-Chain CAN Logger")
    print(f" Output   : {CRYPTO_LOG_FILE}")
    print(f" Alerts   : {ANOMALY_LOG_FILE}")
    print(f" Interface: {CAN_INTERFACE}")
    print("=" * 65)

    # Clear previous log files for a fresh run
    CRYPTO_LOG_FILE.open("w").close()
    ANOMALY_LOG_FILE.open("w").close()

    if SIMULATION_MODE or not CAN_AVAILABLE:
        _listen_simulation()
    else:
        _listen_real()

    print("\n[LOGGER] Running chain verification …")
    result = verify_chain()
    print(f"[LOGGER] Verification result: {result}")
"""
===========================================================================
 BLUETOOTH ATTACK SIMULATOR
 simulate_bluetooth_attack.py
===========================================================================
 Simulates a Bluetooth-based attacker connecting to the vehicle's
 infotainment system and triggering CAN bus attacks through it.

 What it does:
   1. Registers a new rogue Bluetooth device in the infotainment DB
   2. Logs infotainment events: BT connect → scan → command sequence
   3. Injects the chosen CAN attack into attack_log.jsonl
   4. Adds a CAN anomaly index entry (for forensic correlation)
   5. Regenerates the forensic report automatically

 Usage:
   python simulate_bluetooth_attack.py
   python simulate_bluetooth_attack.py --attack deploy_airbags
   python simulate_bluetooth_attack.py --mac "AA:11:BB:22:CC:33" --name "Evil Phone"

===========================================================================
"""

import sys
import json
import sqlite3
import argparse
import random
import hashlib
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from config import (
    INFOTAINMENT_DB, ATTACK_IDS, ATTACK_PAYLOADS,
    ATTACK_DESCRIPTIONS, LOGS_DIR, FINAL_REPORT,
    CRYPTO_LOG_FILE, ANOMALY_LOG_FILE
)

# ─── Available attacks the BT attacker can trigger ────────────────────────────
BT_ATTACKS = {
    "unlock_door":    {"can_id": ATTACK_IDS["DOOR_CONTROL"],   "severity": "MEDIUM"},
    "lock_door":      {"can_id": ATTACK_IDS["DOOR_CONTROL"],   "severity": "MEDIUM"},
    "start_engine":   {"can_id": ATTACK_IDS["ENGINE_REMOTE"],  "severity": "HIGH"},
    "stop_engine":    {"can_id": ATTACK_IDS["ENGINE_REMOTE"],  "severity": "HIGH"},
    "deploy_airbags": {"can_id": ATTACK_IDS["AIRBAG_CONTROL"], "severity": "CRITICAL"},
    "disable_brakes": {"can_id": ATTACK_IDS["LIGHTS_CONTROL"], "severity": "CRITICAL"},
    "spoof_speed":    {"can_id": ATTACK_IDS["SPEED_SENSOR"],   "severity": "HIGH"},
}

LANDMARK_POOL = [
    "Koramangala Signal, Bengaluru",
    "Indiranagar 100ft Road, Bengaluru",
    "Outer Ring Road, Domlur, Bengaluru",
    "Silk Board Junction, Bengaluru",
    "MG Road, Bengaluru",
    "Whitefield Main Road, Bengaluru",
]

# ── Hardcoded "attacker" profiles to pick from ────────────────────────────────
ATTACKER_PROFILES = [
    {"name": "Redmi Note 13 Pro",   "owner": "Suspect-Beta",    "rssi": -71},
    {"name": "iPhone 15 Pro",       "owner": "Suspect-Gamma",   "rssi": -65},
    {"name": "Unknown BLE Scanner", "owner": None,              "rssi": -90},
    {"name": "OnePlus 12R",         "owner": "Suspect-Delta",   "rssi": -68},
]


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + "Z"


def _random_mac() -> str:
    """Generate a random locally-administered MAC address."""
    parts = [random.randint(0, 255) for _ in range(6)]
    parts[0] = (parts[0] & 0xFC) | 0x02   # set locally-administered bit
    return ":".join(f"{b:02X}" for b in parts)


def _compute_entry_hash(prev_hash: str, timestamp: str,
                        can_id: int, data_hex: str) -> str:
    raw = f"{prev_hash}{timestamp}{can_id:03X}{data_hex}"
    return hashlib.sha256(raw.encode()).hexdigest()


def _get_last_chain_hash() -> tuple[int, str]:
    """Read the last seq number and hash from the forensic chain file."""
    if not CRYPTO_LOG_FILE.exists():
        return -1, "GENESIS"
    last_seq, last_hash = -1, "GENESIS"
    with open(CRYPTO_LOG_FILE, encoding="utf-8") as f:
        for line in f:
            try:
                entry = json.loads(line.strip())
                last_seq  = entry["seq"]
                last_hash = entry["entry_hash"]
            except (json.JSONDecodeError, KeyError):
                pass
    return last_seq, last_hash


def _append_to_chain(seq: int, timestamp: str, can_id: int,
                     dlc: int, data_hex: str, entry_hash: str,
                     flag_reason: str) -> None:
    entry = {
        "seq":         seq,
        "timestamp":   timestamp,
        "can_id":      f"0x{can_id:03X}",
        "dlc":         dlc,
        "data_hex":    data_hex,
        "entry_hash":  entry_hash,
        "flagged":     True,
        "flag_reason": flag_reason,
    }
    with open(CRYPTO_LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


def _append_anomaly_alert(timestamp: str, can_id: int, dlc: int,
                          data_hex: str, flag_reason: str,
                          severity: str, entry_hash: str) -> None:
    alert = {
        "type":        "CRYPTO_LOGGER_ALERT",
        "seq":         -1,
        "timestamp":   timestamp,
        "can_id":      f"0x{can_id:03X}",
        "dlc":         dlc,
        "data_hex":    data_hex,
        "flag_reason": flag_reason,
        "entry_hash":  entry_hash,
        "severity":    severity,
    }
    with open(ANOMALY_LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(alert) + "\n")


def _append_attack_log(timestamp: str, mac: str, device_name: str,
                       attack: str, can_id: int, payload: bytes,
                       severity: str) -> None:
    event = {
        "timestamp":        timestamp,
        "attacker_ip":      "BT:" + mac,
        "user_agent":       f"Bluetooth/{device_name}",
        "command":          attack,
        "can_id":           f"0x{can_id:03X}",
        "payload_hex":      payload.hex(),
        "description":      ATTACK_DESCRIPTIONS[attack],
        "injection_status": "SIMULATED",
        "source":           "bluetooth",
        "severity":         severity,
    }
    attack_log = LOGS_DIR / "attack_log.jsonl"
    with open(attack_log, "a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")


def simulate_bluetooth_attack(
    attack: str,
    mac: str | None = None,
    device_name: str | None = None,
    owner: str | None = None,
    rssi: int | None = None,
) -> None:

    if attack not in BT_ATTACKS:
        print(f"[BT-SIM] ✗ Unknown attack: '{attack}'")
        print(f"[BT-SIM]   Valid options: {list(BT_ATTACKS.keys())}")
        sys.exit(1)

    if not INFOTAINMENT_DB.exists():
        print(f"[BT-SIM] ✗ Infotainment DB not found: {INFOTAINMENT_DB}")
        print("[BT-SIM]   Run the full pipeline first.")
        sys.exit(1)

    # ── Pick attacker profile if not specified ────────────────────────────
    if mac is None:
        profile     = random.choice(ATTACKER_PROFILES)
        mac         = _random_mac()
        device_name = device_name or profile["name"]
        owner       = owner       or profile["owner"]
        rssi        = rssi        or profile["rssi"]
    else:
        device_name = device_name or "Unknown Device"
        owner       = owner
        rssi        = rssi or -75

    attack_cfg = BT_ATTACKS[attack]
    can_id     = attack_cfg["can_id"]
    severity   = attack_cfg["severity"]
    payload    = ATTACK_PAYLOADS[attack]
    data_hex   = payload.hex().upper()
    dlc        = len(payload)
    landmark   = random.choice(LANDMARK_POOL)

    # ── Timestamps ────────────────────────────────────────────────────────
    now         = datetime.utcnow()
    bt_connect  = now - timedelta(seconds=random.randint(10, 60))
    scan_time   = now - timedelta(seconds=random.randint(3, 9))
    attack_time = now
    bt_disconnect = now + timedelta(seconds=random.randint(5, 30))

    ts_attack = _iso(attack_time)

    print("\n" + "═" * 60)
    print(" BLUETOOTH ATTACK SIMULATOR")
    print("═" * 60)
    print(f"  Attack       : {attack.upper()}")
    print(f"  CAN ID       : 0x{can_id:03X}")
    print(f"  Payload      : {data_hex}")
    print(f"  Severity     : {severity}")
    print(f"  Attacker MAC : {mac}")
    print(f"  Device       : {device_name}")
    print(f"  Owner        : {owner or 'UNKNOWN'}")
    print(f"  RSSI         : {rssi} dBm")
    print(f"  Timestamp    : {ts_attack}")
    print(f"  Location     : {landmark}")
    print("═" * 60)

    conn = sqlite3.connect(INFOTAINMENT_DB)
    cur  = conn.cursor()

    # ── 1. Register the rogue BT device ──────────────────────────────────
    cur.execute(
        """INSERT INTO bluetooth_devices
           (device_name, mac_address, owner_alias, paired,
            connected_at, disconnected_at, rssi_dbm)
           VALUES (?,?,?,?,?,?,?)""",
        (device_name, mac, owner, 0,
         _iso(bt_connect), _iso(bt_disconnect), rssi)
    )
    print(f"\n[BT-SIM] ✓ Rogue device registered in bluetooth_devices")
    print(f"          {device_name} ({mac})  RSSI={rssi} dBm")

    # ── 2. Log infotainment events ────────────────────────────────────────
    events = [
        (_iso(bt_connect),   "SYSTEM",
         f"Bluetooth connected: {device_name} ({mac})", mac, 0),

        (_iso(scan_time),    "SYSTEM",
         f"BLE scan initiated by {mac}", mac, 0),

        (_iso(attack_time),  "SYSTEM",
         f"⚠  ATTACK: {attack} command received via Bluetooth ({mac})", mac, 0),

        (_iso(attack_time + timedelta(seconds=1)), "SYSTEM",
         f"CAN frame injected: ID=0x{can_id:03X} DATA={data_hex}", None, 0),

        (_iso(bt_disconnect),"SYSTEM",
         f"Bluetooth disconnected: {device_name} ({mac})", mac, 0),
    ]

    cur.executemany(
        """INSERT INTO infotainment_events
           (timestamp, event_type, detail, source_mac, duration_s)
           VALUES (?,?,?,?,?)""",
        events,
    )
    print(f"[BT-SIM] ✓ {len(events)} infotainment events logged")

    # ── 3. Add CAN anomaly index entry ────────────────────────────────────
    # Get closest GPS fix
    cur.execute(
        "SELECT latitude, longitude FROM gps_breadcrumbs "
        "ORDER BY ABS(julianday(timestamp) - julianday(?)) LIMIT 1",
        (ts_attack,)
    )
    row = cur.fetchone()
    gps_lat = row[0] + random.uniform(-0.0005, 0.0005) if row else 12.9716
    gps_lon = row[1] + random.uniform(-0.0005, 0.0005) if row else 77.5946

    cur.execute(
        """INSERT INTO can_anomaly_index
           (can_timestamp, can_id, data_hex, flag_reason, severity,
            bt_device_mac, gps_lat, gps_lon, nearest_landmark)
           VALUES (?,?,?,?,?,?,?,?,?)""",
        (ts_attack, f"0x{can_id:03X}", data_hex,
         f"BT_ATTACK:{attack}", severity,
         mac, round(gps_lat, 7), round(gps_lon, 7), landmark)
    )
    print(f"[BT-SIM] ✓ CAN anomaly index entry added")

    conn.commit()
    conn.close()

    # ── 4. Append to forensic chain ───────────────────────────────────────
    last_seq, prev_hash = _get_last_chain_hash()
    new_seq   = last_seq + 1
    entry_hash = _compute_entry_hash(prev_hash, ts_attack, can_id, data_hex)
    _append_to_chain(new_seq, ts_attack, can_id, dlc, data_hex,
                     entry_hash, f"BT_ATTACK:{attack}")
    print(f"[BT-SIM] ✓ Forensic chain extended  seq={new_seq}  "
          f"hash=…{entry_hash[-8:]}")

    # ── 5. Append anomaly alert ───────────────────────────────────────────
    _append_anomaly_alert(ts_attack, can_id, dlc, data_hex,
                          f"BT_ATTACK:{attack}", severity, entry_hash)
    print(f"[BT-SIM] ✓ Anomaly alert written ({severity})")

    # ── 6. Append attack log ──────────────────────────────────────────────
    _append_attack_log(ts_attack, mac, device_name, attack,
                       can_id, payload, severity)
    print(f"[BT-SIM] ✓ Attack log entry written")

    # ── 7. Regenerate the forensic report ────────────────────────────────
    print(f"\n[BT-SIM] Regenerating forensic report …")
    sys.path.insert(0, str(Path(__file__).parent))
    from forensic_query_engine import run_attribution
    run_attribution()

    print("\n" + "═" * 60)
    print(f" ✓  BLUETOOTH ATTACK SIMULATION COMPLETE")
    print(f"    Attack     : {attack}")
    print(f"    Attacker   : {device_name} [{mac}]")
    print(f"    Evidence   : forensic_logs/attack_log.jsonl")
    print(f"    Report     : {FINAL_REPORT}")
    print("═" * 60 + "\n")


# ════════════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ════════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Simulate a Bluetooth-sourced CAN bus attack")
    parser.add_argument(
        "--attack", default="unlock_door",
        choices=list(BT_ATTACKS.keys()),
        help="Attack type to simulate (default: unlock_door)")
    parser.add_argument(
        "--mac", default=None,
        help="Custom attacker MAC address (random if not set)")
    parser.add_argument(
        "--name", default=None,
        help="Custom device name (random profile if not set)")
    parser.add_argument(
        "--owner", default=None,
        help="Owner alias for the attacker device")
    parser.add_argument(
        "--list", action="store_true",
        help="List available attacks and exit")
    args = parser.parse_args()

    if args.list:
        print("\nAvailable Bluetooth attacks:")
        for name, cfg in BT_ATTACKS.items():
            desc = ATTACK_DESCRIPTIONS[name]
            print(f"  {name:<20} CAN=0x{cfg['can_id']:03X}  "
                  f"Severity={cfg['severity']:<8}  {desc}")
        print()
        sys.exit(0)

    simulate_bluetooth_attack(
        attack=args.attack,
        mac=args.mac,
        device_name=args.name,
        owner=args.owner,
    )

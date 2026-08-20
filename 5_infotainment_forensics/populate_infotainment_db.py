"""
===========================================================================
 STEP 5a — INFOTAINMENT DATABASE SETUP & POPULATION
 step5a_populate_infotainment.py
===========================================================================
 Creates and populates a SQLite database that mirrors the kind of data
 stored inside a modern vehicle's infotainment head-unit:

   bluetooth_devices     – paired and actively-connected phones/devices
   gps_breadcrumbs       – GNSS position fixes (1 Hz typical)
   infotainment_events   – media play/pause, phone calls, app launches
   can_anomaly_index     – cross-reference table linking CAN alerts to
                           the above tables (the forensic pivot point)

 The mock data is centred around the attack timestamp so that
 step5b_infotainment_forensics.py can demonstrate attribution.

 Run:  python step5a_populate_infotainment.py
 Output: database/infotainment.db
===========================================================================
"""

import sys
import sqlite3
import random
from datetime import datetime, timedelta

sys.path.insert(0, str(__import__("pathlib").Path(__file__).parent.parent))
from config import INFOTAINMENT_DB, ATTACK_IDS, ATTACK_PAYLOADS

random.seed(99)

# ─── Anchor the entire scenario to a fixed "attack time" ──────────────────────
ATTACK_DATETIME = datetime(2026, 1, 1, 14, 21, 46)   # 14:21:46 UTC

# ─── Simulated suspect device ─────────────────────────────────────────────────
SUSPECT_DEVICE = {
    "name":    "OnePlus 11R",
    "mac":     "AA:BB:CC:DD:EE:FF",
    "owner":   "Suspect-Alpha",
    "phone":   "+91-98XXXXXXXX",
}

# ─── Simulated victim vehicle ─────────────────────────────────────────────────
VEHICLE = {
    "vin":   "1HGCM82633A123456",
    "plate": "KA01AB1234",
    "model": "Tata Nexon EV Prime 2024",
}

# ─── Starting GPS co-ordinates (Bengaluru, India) ────────────────────────────
BASE_LAT = 12.9716
BASE_LON = 77.5946


# ════════════════════════════════════════════════════════════════════════════════
#  SCHEMA CREATION
# ════════════════════════════════════════════════════════════════════════════════

_SCHEMA = """
PRAGMA journal_mode=WAL;

-- Bluetooth devices seen by the infotainment system
CREATE TABLE IF NOT EXISTS bluetooth_devices (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    device_name  TEXT    NOT NULL,
    mac_address  TEXT    NOT NULL,
    owner_alias  TEXT,
    paired       INTEGER DEFAULT 1,       -- 1 = paired, 0 = scan-only
    connected_at TEXT    NOT NULL,        -- ISO-8601 UTC
    disconnected_at TEXT,                 -- NULL if still connected
    rssi_dbm     INTEGER                  -- signal strength (negative)
);

-- GNSS position fixes from the built-in navigation module
CREATE TABLE IF NOT EXISTS gps_breadcrumbs (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp    TEXT    NOT NULL,        -- ISO-8601 UTC
    latitude     REAL    NOT NULL,
    longitude    REAL    NOT NULL,
    altitude_m   REAL,
    speed_kmh    REAL,
    heading_deg  REAL,
    hdop         REAL,                    -- horizontal dilution of precision
    satellites   INTEGER
);

-- Infotainment system event log (media, calls, apps, notifications)
CREATE TABLE IF NOT EXISTS infotainment_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp    TEXT    NOT NULL,
    event_type   TEXT    NOT NULL,        -- MEDIA, CALL, NAVIGATION, SYSTEM
    detail       TEXT,
    source_mac   TEXT,                    -- Bluetooth MAC if device-sourced
    duration_s   INTEGER                  -- duration in seconds where applicable
);

-- Cross-reference: maps CAN anomalies → co-incident infotainment context
CREATE TABLE IF NOT EXISTS can_anomaly_index (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    can_timestamp    TEXT    NOT NULL,
    can_id           TEXT    NOT NULL,
    data_hex         TEXT    NOT NULL,
    flag_reason      TEXT,
    severity         TEXT,
    -- FK to forensic context
    bt_device_mac    TEXT,               -- which phone was connected?
    gps_lat          REAL,               -- vehicle location at that moment
    gps_lon          REAL,
    nearest_landmark TEXT
);

-- Vehicle identity metadata
CREATE TABLE IF NOT EXISTS vehicle_info (
    key   TEXT PRIMARY KEY,
    value TEXT
);
"""


# ════════════════════════════════════════════════════════════════════════════════
#  DATA GENERATORS
# ════════════════════════════════════════════════════════════════════════════════

def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + "Z"


def _populate_vehicle_info(cur):
    rows = list(VEHICLE.items()) + [
        ("manufacture_year", "2024"),
        ("color",            "Pristine White"),
        ("fuel_type",        "Electric"),
        ("mileage_km",       "18423"),
    ]
    cur.executemany(
        "INSERT OR REPLACE INTO vehicle_info VALUES (?,?)", rows)


def _populate_bluetooth(cur):
    """
    Insert 3 devices:
      1. Suspect device – connected 4 minutes before attack, still connected
      2. Innocent paired device – not connected at attack time
      3. Anonymous scan-only device detected briefly near attack time
    """
    rows = [
        # Suspect phone
        (
            SUSPECT_DEVICE["name"],
            SUSPECT_DEVICE["mac"],
            SUSPECT_DEVICE["owner"],
            1,
            _iso(ATTACK_DATETIME - timedelta(minutes=4)),
            None,                              # still connected
            -62,
        ),
        # Owner's own phone (not connected during attack — away from car)
        (
            "Samsung Galaxy S23",
            "11:22:33:44:55:66",
            "Vehicle-Owner",
            1,
            _iso(ATTACK_DATETIME - timedelta(hours=2, minutes=15)),
            _iso(ATTACK_DATETIME - timedelta(hours=1, minutes=50)),
            -75,
        ),
        # Anonymous device (drive-by scan?)
        (
            "Unknown BLE Device",
            "DE:AD:BE:EF:CA:FE",
            None,
            0,
            _iso(ATTACK_DATETIME - timedelta(seconds=90)),
            _iso(ATTACK_DATETIME + timedelta(seconds=30)),
            -88,
        ),
    ]
    cur.executemany(
        """INSERT INTO bluetooth_devices
           (device_name, mac_address, owner_alias, paired,
            connected_at, disconnected_at, rssi_dbm)
           VALUES (?,?,?,?,?,?,?)""",
        rows,
    )


def _populate_gps(cur):
    """Insert 60 position fixes, one per second, centred on the attack."""
    fixes   = []
    start   = ATTACK_DATETIME - timedelta(seconds=30)
    # Simple straight-line trajectory heading north-east
    lat, lon = BASE_LAT, BASE_LON
    speed    = 42.0   # km/h

    for i in range(60):
        ts      = _iso(start + timedelta(seconds=i))
        # Move ~11.7 m per second at 42 km/h
        lat    += 0.000105  * random.uniform(0.95, 1.05)
        lon    += 0.000088  * random.uniform(0.95, 1.05)
        hdop    = round(random.uniform(0.9, 1.4), 2)
        sats    = random.randint(8, 12)
        alt     = round(920 + random.uniform(-1, 1), 1)

        fixes.append((ts, round(lat, 7), round(lon, 7),
                      alt, round(speed, 1), 42.0, hdop, sats))

    cur.executemany(
        """INSERT INTO gps_breadcrumbs
           (timestamp, latitude, longitude, altitude_m,
            speed_kmh, heading_deg, hdop, satellites)
           VALUES (?,?,?,?,?,?,?,?)""",
        fixes,
    )


def _populate_events(cur):
    """Insert infotainment events before, during, and after the attack."""
    events = [
        # ── Before attack ──────────────────────────────────────────────
        (_iso(ATTACK_DATETIME - timedelta(minutes=10)),
         "MEDIA",      "Playing: Spotify – 'Blinding Lights'",
         SUSPECT_DEVICE["mac"], 0),

        (_iso(ATTACK_DATETIME - timedelta(minutes=6)),
         "NAVIGATION", "Destination set: MG Road, Bengaluru",
         SUSPECT_DEVICE["mac"], 0),

        (_iso(ATTACK_DATETIME - timedelta(minutes=4)),
         "SYSTEM",     f"Bluetooth connected: {SUSPECT_DEVICE['name']} "
                       f"({SUSPECT_DEVICE['mac']})",
         SUSPECT_DEVICE["mac"], 0),

        (_iso(ATTACK_DATETIME - timedelta(minutes=2)),
         "CALL",       f"Outgoing call to {SUSPECT_DEVICE['phone']}",
         SUSPECT_DEVICE["mac"], 47),

        # ── Attack window ──────────────────────────────────────────────
        (_iso(ATTACK_DATETIME - timedelta(seconds=5)),
         "SYSTEM",     "Unknown BLE device scanned: DE:AD:BE:EF:CA:FE",
         "DE:AD:BE:EF:CA:FE", 0),

        (_iso(ATTACK_DATETIME),
         "SYSTEM",     "⚠  Unexpected door-unlock event (no key proximity)",
         None, 0),

        (_iso(ATTACK_DATETIME + timedelta(seconds=8)),
         "SYSTEM",     "⚠  Engine-start command received (no ignition button pressed)",
         None, 0),

        (_iso(ATTACK_DATETIME + timedelta(seconds=15)),
         "SYSTEM",     "CRITICAL — Airbag-deploy command detected on CAN bus",
         None, 0),

        # ── After attack ───────────────────────────────────────────────
        (_iso(ATTACK_DATETIME + timedelta(minutes=1)),
         "SYSTEM",     "Vehicle safety system self-test triggered",
         None, 0),

        (_iso(ATTACK_DATETIME + timedelta(minutes=3)),
         "CALL",       "Incoming call – owner's number",
         "11:22:33:44:55:66", 128),
    ]

    cur.executemany(
        """INSERT INTO infotainment_events
           (timestamp, event_type, detail, source_mac, duration_s)
           VALUES (?,?,?,?,?)""",
        events,
    )


def _populate_can_anomaly_index(cur):
    """
    Pre-joined table so forensic queries are a single SELECT.
    In a real system this would be filled by the logger + IDS pipeline.
    """
    # Fetch GPS fix closest to attack time
    cur.execute(
        "SELECT latitude, longitude FROM gps_breadcrumbs "
        "ORDER BY ABS(julianday(timestamp) - julianday(?)) LIMIT 1",
        (_iso(ATTACK_DATETIME),)
    )
    row = cur.fetchone()
    lat, lon = (row if row else (BASE_LAT, BASE_LON))

    attacks = [
        (_iso(ATTACK_DATETIME),
         "0x100", ATTACK_PAYLOADS["unlock_door"].hex().upper(),
         "KNOWN_ATTACK:unlock_door", "MEDIUM",
         SUSPECT_DEVICE["mac"], lat, lon,
         "Outer Ring Road, Domlur, Bengaluru"),

        (_iso(ATTACK_DATETIME + timedelta(seconds=8)),
         "0x300", ATTACK_PAYLOADS["start_engine"].hex().upper(),
         "KNOWN_ATTACK:start_engine", "HIGH",
         SUSPECT_DEVICE["mac"], lat + 0.0002, lon + 0.0003,
         "Outer Ring Road, Domlur, Bengaluru"),

        (_iso(ATTACK_DATETIME + timedelta(seconds=15)),
         "0x200", ATTACK_PAYLOADS["deploy_airbags"].hex().upper(),
         "KNOWN_ATTACK:deploy_airbags", "CRITICAL",
         SUSPECT_DEVICE["mac"], lat + 0.0004, lon + 0.0006,
         "Indiranagar Signal, Bengaluru"),
    ]

    cur.executemany(
        """INSERT INTO can_anomaly_index
           (can_timestamp, can_id, data_hex, flag_reason, severity,
            bt_device_mac, gps_lat, gps_lon, nearest_landmark)
           VALUES (?,?,?,?,?,?,?,?,?)""",
        attacks,
    )


# ════════════════════════════════════════════════════════════════════════════════
#  MAIN
# ════════════════════════════════════════════════════════════════════════════════

def build_database() -> None:
    print("=" * 65)
    print(" STEP 5a — Infotainment SQLite Database Setup")
    print(f" Output: {INFOTAINMENT_DB}")
    print("=" * 65)

    conn = sqlite3.connect(INFOTAINMENT_DB)
    cur  = conn.cursor()
    cur.executescript(_SCHEMA)

    _populate_vehicle_info(cur)
    print("[DB] ✓ Vehicle info inserted")

    _populate_bluetooth(cur)
    print("[DB] ✓ Bluetooth device records inserted")

    _populate_gps(cur)
    print("[DB] ✓ GPS breadcrumbs inserted (60 fixes)")

    _populate_events(cur)
    print("[DB] ✓ Infotainment events inserted")

    _populate_can_anomaly_index(cur)
    print("[DB] ✓ CAN anomaly cross-reference index inserted")

    conn.commit()
    conn.close()
    print(f"\n[DB] ✓ Database ready at {INFOTAINMENT_DB}")


if __name__ == "__main__":
    build_database()
"""
===========================================================================
 STEP 5b — INFOTAINMENT FORENSIC ATTRIBUTION ENGINE
 step5b_infotainment_forensics.py
===========================================================================
 Queries the SQLite infotainment database around the CAN attack timestamp
 and correlates:
   • Which Bluetooth device was connected? (→ physical suspect)
   • What was the vehicle's GPS position? (→ crime scene)
   • What infotainment events occurred ±5 min of the attack?
   • Was there a call made / received that correlates to the attack?

 Outputs a structured plain-text attribution report to
   reports/forensic_report.txt
 and also prints a formatted summary to stdout.

 Run:  python step5b_infotainment_forensics.py
===========================================================================
"""

import sys
import json
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from config import INFOTAINMENT_DB, ANOMALY_LOG_FILE, FINAL_REPORT

# ─── Window either side of each CAN anomaly to search for context ─────────────
WINDOW_BEFORE_S = 300   # 5 minutes
WINDOW_AFTER_S  = 120   # 2 minutes


# ════════════════════════════════════════════════════════════════════════════════
#  DB HELPERS
# ════════════════════════════════════════════════════════════════════════════════

def _db() -> sqlite3.Connection:
    if not INFOTAINMENT_DB.exists():
        raise FileNotFoundError(
            f"Database not found: {INFOTAINMENT_DB}\n"
            "Run step5a_populate_infotainment.py first.")
    conn = sqlite3.connect(INFOTAINMENT_DB)
    conn.row_factory = sqlite3.Row
    return conn


def _load_can_anomalies(conn) -> list:
    """Return all CAN anomaly index rows (critical first)."""
    rows = conn.execute(
        """SELECT * FROM can_anomaly_index
           ORDER BY
             CASE severity WHEN 'CRITICAL' THEN 1
                           WHEN 'HIGH'     THEN 2
                           ELSE 3 END,
             can_timestamp"""
    ).fetchall()
    return [dict(r) for r in rows]


def _bt_device_at(conn, ts_str: str) -> list:
    """Bluetooth devices connected during the window around ts_str."""
    ts = datetime.fromisoformat(ts_str.rstrip("Z"))
    t0 = (ts - timedelta(seconds=WINDOW_BEFORE_S)).strftime("%Y-%m-%dT%H:%M:%SZ")
    t1 = (ts + timedelta(seconds=WINDOW_AFTER_S)).strftime("%Y-%m-%dT%H:%M:%SZ")

    rows = conn.execute(
        """SELECT * FROM bluetooth_devices
           WHERE connected_at <= ?
             AND (disconnected_at IS NULL OR disconnected_at >= ?)
           ORDER BY rssi_dbm DESC""",
        (t1, t0)
    ).fetchall()
    return [dict(r) for r in rows]


def _gps_at(conn, ts_str: str) -> dict | None:
    """Closest GPS fix to ts_str."""
    row = conn.execute(
        """SELECT * FROM gps_breadcrumbs
           ORDER BY ABS(julianday(timestamp) - julianday(?)) LIMIT 1""",
        (ts_str,)
    ).fetchone()
    return dict(row) if row else None


def _events_around(conn, ts_str: str) -> list:
    """Infotainment events within the search window."""
    ts = datetime.fromisoformat(ts_str.rstrip("Z"))
    t0 = (ts - timedelta(seconds=WINDOW_BEFORE_S)).strftime("%Y-%m-%dT%H:%M:%SZ")
    t1 = (ts + timedelta(seconds=WINDOW_AFTER_S)).strftime("%Y-%m-%dT%H:%M:%SZ")

    rows = conn.execute(
        """SELECT * FROM infotainment_events
           WHERE timestamp BETWEEN ? AND ?
           ORDER BY timestamp""",
        (t0, t1)
    ).fetchall()
    return [dict(r) for r in rows]


def _load_ids_alerts() -> list:
    """Read IDS/crypto-logger anomaly alerts from the JSONL file."""
    alerts = []
    try:
        with open(ANOMALY_LOG_FILE, encoding="utf-8") as f:
            for line in f:
                try:
                    alerts.append(json.loads(line.strip()))
                except json.JSONDecodeError:
                    pass
    except FileNotFoundError:
        pass
    return alerts


# ════════════════════════════════════════════════════════════════════════════════
#  REPORT BUILDER
# ════════════════════════════════════════════════════════════════════════════════

_SEP  = "═" * 68
_SEP2 = "─" * 68

def _section(title: str) -> str:
    return f"\n{_SEP}\n  {title}\n{_SEP}\n"


def _build_report(anomalies: list, ids_alerts: list, conn) -> str:
    lines = []

    # ── Cover page ─────────────────────────────────────────────────────────
    now = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    lines += [
        _SEP,
        "  DIGITAL FORENSIC REPORT — VEHICLE CYBERSECURITY INCIDENT",
        _SEP,
        f"  Case Reference  : VEH-CYBER-{datetime.utcnow().strftime('%Y%m%d')}-001",
        f"  Report Generated: {now}",
        f"  Investigator    : [Shreyansh Subham / PES University]",
        f"  Classification  : CONFIDENTIAL — FOR COURT USE ONLY",
        _SEP,
    ]

    # ── Vehicle info ────────────────────────────────────────────────────────
    lines.append(_section("1. VEHICLE UNDER INVESTIGATION"))
    info = {r["key"]: r["value"]
            for r in conn.execute("SELECT key, value FROM vehicle_info")}
    for k, v in info.items():
        lines.append(f"  {k:<24}: {v}")

    # ── CAN anomaly summary ─────────────────────────────────────────────────
    lines.append(_section("2. CAN BUS ANOMALY SUMMARY"))
    if not anomalies:
        lines.append("  No anomalies found in the cross-reference index.")
    else:
        lines.append(f"  Total anomalous CAN frames indexed: {len(anomalies)}\n")
        for i, a in enumerate(anomalies, 1):
            lines += [
                f"  [{i}] Severity  : {a['severity']}",
                f"       Timestamp : {a['can_timestamp']}",
                f"       CAN ID    : {a['can_id']}",
                f"       Payload   : {a['data_hex']}",
                f"       Reason    : {a['flag_reason']}",
                f"       Location  : {a['nearest_landmark']}",
                f"       GPS       : {a['gps_lat']:.7f}, {a['gps_lon']:.7f}",
                "",
            ]

    # ── IDS model alerts ────────────────────────────────────────────────────
    lines.append(_section("3. ML IDS ALERT LOG"))
    if not ids_alerts:
        lines.append("  No IDS alerts found (run step3c_realtime_ids.py).")
    else:
        for alert in ids_alerts[:10]:   # show first 10
            ts      = alert.get("timestamp", "?")
            cid     = alert.get("can_id", "?")
            reason  = alert.get("flag_reason", alert.get("confidence_pct", "?"))
            sev     = alert.get("severity", "?")
            lines.append(f"  {ts}  CAN={cid}  Severity={sev}  Reason={reason}")

    # ── Bluetooth attribution ───────────────────────────────────────────────
    lines.append(_section("4. BLUETOOTH DEVICE ATTRIBUTION"))
    if anomalies:
        pivot_ts = anomalies[0]["can_timestamp"]     # most critical event
        bt_devs  = _bt_device_at(conn, pivot_ts)
        if bt_devs:
            lines.append(
                f"  Devices connected during attack window "
                f"(±{WINDOW_BEFORE_S//60} min of {pivot_ts}):\n")
            for d in bt_devs:
                tag = "⚠  SUSPECT" if d["paired"] == 0 else "📱"
                lines += [
                    f"  {tag} Device Name  : {d['device_name']}",
                    f"     MAC Address  : {d['mac_address']}",
                    f"     Owner Alias  : {d['owner_alias'] or 'UNKNOWN'}",
                    f"     Connected At : {d['connected_at']}",
                    f"     Disconnected : {d['disconnected_at'] or 'STILL CONNECTED'}",
                    f"     Signal (RSSI): {d['rssi_dbm']} dBm",
                    "",
                ]
        else:
            lines.append("  No Bluetooth devices connected during attack window.")
    else:
        lines.append("  No anomalies to pivot from.")

    # ── GPS evidence ────────────────────────────────────────────────────────
    lines.append(_section("5. GPS LOCATION EVIDENCE"))
    if anomalies:
        for a in anomalies:
            gps = _gps_at(conn, a["can_timestamp"])
            if gps:
                lines += [
                    f"  Attack: {a['flag_reason']}",
                    f"    Timestamp  : {a['can_timestamp']}",
                    f"    Latitude   : {gps['latitude']:.7f}°N",
                    f"    Longitude  : {gps['longitude']:.7f}°E",
                    f"    Speed      : {gps['speed_kmh']:.1f} km/h",
                    f"    Altitude   : {gps['altitude_m']} m",
                    f"    Satellites : {gps['satellites']}  HDOP: {gps['hdop']}",
                    f"    Landmark   : {a['nearest_landmark']}",
                    "",
                ]

    # ── Infotainment event timeline ─────────────────────────────────────────
    lines.append(_section("6. INFOTAINMENT EVENT TIMELINE (±5 min of attack)"))
    if anomalies:
        events = _events_around(conn, anomalies[0]["can_timestamp"])
        if events:
            for e in events:
                src = f"  [{e['source_mac']}]" if e["source_mac"] else ""
                lines.append(
                    f"  {e['timestamp']}  [{e['event_type']:11s}]"
                    f"  {e['detail']}{src}")
        else:
            lines.append("  No infotainment events in window.")

    # ── Chain-of-custody statement ──────────────────────────────────────────
    lines.append(_section("7. CHAIN OF CUSTODY & EVIDENCE INTEGRITY"))
    lines += [
        "  All CAN bus data was captured via a cryptographic SHA-256",
        "  hash chain (see forensic_logs/forensic_chain.jsonl).",
        "  Each log entry's hash encodes the previous entry's hash,",
        "  making retroactive tampering mathematically detectable.",
        "",
        "  Chain verification should be run with:",
        "    from step2_crypto_logger import verify_chain",
        "    result = verify_chain()",
        "",
        "  The chain is considered INTACT if result['valid'] == True.",
    ]

    # ── Conclusion ──────────────────────────────────────────────────────────
    lines.append(_section("8. FORENSIC CONCLUSION & ATTRIBUTION"))

    suspect = "UNKNOWN"
    if anomalies:
        mac = anomalies[0].get("bt_device_mac")
        if mac:
            row = conn.execute(
                "SELECT device_name, owner_alias FROM bluetooth_devices "
                "WHERE mac_address=?", (mac,)).fetchone()
            if row:
                suspect = (f"{row['device_name']} "
                           f"(owner: {row['owner_alias'] or 'UNKNOWN'},"
                           f" MAC: {mac})")

    lines += [
        "  Based on the correlation of:",
        "    (a) CAN bus anomaly timestamps (forensic chain)",
        "    (b) ML-IDS reconstruction error alerts",
        "    (c) Bluetooth proximity records",
        "    (d) GPS positioning data",
        "    (e) Infotainment event log",
        "",
        f"  The device most closely associated with the attack is:",
        f"    {suspect}",
        "",
        "  This report, together with the cryptographically-verified",
        "  forensic_chain.jsonl, constitutes digital evidence suitable",
        "  for presentation in legal proceedings.",
        "",
        _SEP,
        "  END OF REPORT",
        _SEP,
    ]

    return "\n".join(lines)


# ════════════════════════════════════════════════════════════════════════════════
#  MAIN
# ════════════════════════════════════════════════════════════════════════════════

def run_attribution() -> str:
    print("=" * 68)
    print(" STEP 5b — Infotainment Forensic Attribution Engine")
    print(f" DB: {INFOTAINMENT_DB}")
    print("=" * 68)

    conn       = _db()
    anomalies  = _load_can_anomalies(conn)
    ids_alerts = _load_ids_alerts()

    print(f"[FORENSICS] Found {len(anomalies)} indexed CAN anomalies.")
    print(f"[FORENSICS] Found {len(ids_alerts)} IDS alert entries.")

    report = _build_report(anomalies, ids_alerts, conn)
    conn.close()

    # Save to file — explicit UTF-8 so Unicode box-drawing chars survive on Windows
    with open(FINAL_REPORT, "w", encoding="utf-8") as f:
        f.write(report)

    # Print to stdout — encode to UTF-8 bytes then write to the raw buffer
    # so Windows consoles that aren't UTF-8 don't raise UnicodeEncodeError
    import sys as _sys
    safe_report = report.encode("utf-8", errors="replace").decode(
        _sys.stdout.encoding or "utf-8", errors="replace")
    print(safe_report)
    print(f"\n[FORENSICS] ✓ Report saved → {FINAL_REPORT}")
    return report


if __name__ == "__main__":
    run_attribution()
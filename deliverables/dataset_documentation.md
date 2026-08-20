# Dataset Documentation

> **Project**: Crime-to-Courtroom Automotive Forensics Framework
> **Institution**: PES University | Digital Forensics Lab
> **Authors**: Shreyansh Subham (PES1UG23AM294), Vinaya P (PES1UG23CS)
> **Document Date**: 2026-06-24 08:26:56 UTC

---

## 1. Dataset Overview

| Metric | Value |
|--------|-------|
| Total attack scenarios | 7 distinct attack types |
| Total attack events logged | 30 |
| Successful attack injections | 15 |
| Failed injection attempts | 15 |
| CAN frames in forensic hash chain | 171 |
| Anomaly / IDS alerts | 122 |
| Normal CAN training frames | 16,500 |
| Normal sessions captured | 1 (baseline capture, 500 frames) |
| Attack sessions captured | 3 (Pipeline run x2, Bluetooth x1) |
| Distinct attacker IPs/MACs | 4+ (203.0.113.42, multiple BT MACs) |

---

## 2. Attack Scenarios

| # | Attack Type | CAN ID | Severity | Target Subsystem |
|---|-------------|--------|----------|-----------------|
| 1 | Unlock Door | `0x100` | MEDIUM | Body Control Module (BCM) — Door Locks |
| 2 | Lock Door | `0x100` | MEDIUM | Body Control Module (BCM) — Door Locks |
| 3 | Deploy Airbags | `0x200` | CRITICAL | Airbag / SRS Control Module |
| 4 | Start Engine | `0x300` | HIGH | Engine Control Unit (ECU) — Ignition |
| 5 | Stop Engine | `0x300` | HIGH | Engine Control Unit (ECU) — Ignition |
| 6 | Disable Brakes | `0x160` | CRITICAL | Anti-lock Braking System (ABS) / ESC Module |
| 7 | Spoof Speed | `0x0B0` | HIGH | Vehicle Speed Sensor / ADAS / Cruise Control |

---

## 3. Data Collection Methodology

### 3.1 Normal Traffic Baseline

Normal CAN traffic generated using `3_ml_ids/generate_training_data.py`.
Simulates realistic ECU message patterns for 10 CAN IDs (0x0A0-0x140)
with realistic DLC distributions and data-byte value ranges.

- **Rows generated**: 16,500
- **ECU IDs**: 10 (Engine, Speed, Throttle, Brake, Steering, Transmission,
  Climate, Infotainment, Battery, Fuel)
- **File**: `data/normal_can_traffic.csv`

### 3.2 Attack Traffic Collection

**Vector A -- Remote HTTP (ngrok)**
1. Flask attack server started locally on port 5000
2. ngrok tunnel created: `ngrok http 5000` -> public HTTPS URL
3. Attacker (simulated: 203.0.113.42) navigates to URL and triggers attacks
4. Server injects CAN frames via python-can simulation bus
5. Each request logged to `forensic_logs/attack_log.jsonl`

**Vector B -- Bluetooth BLE (proximity)**
1. `simulate_bluetooth_attack.py` run with attacker MAC address
2. Rogue BT device registered in infotainment SQLite DB
3. CAN frame injected and logged to hash chain

### 3.3 Forensic Capture Pipeline

All CAN frames captured by `2_crypto_logger/crypto_can_logger.py`:
- Background thread logging all CAN frames with SHA-256 chain
- Anomalous frames flagged if payload matches known attack patterns
- ML-IDS (`3_ml_ids/realtime_ids.py`) scores each frame simultaneously

---

## 4. Dataset File Structure

```
crime_to_courtroom/
  data/
    normal_can_traffic.csv          <- 15,000 normal frames (training)
  forensic_logs/
    attack_log.jsonl                <- attack events (all sessions)
    forensic_chain.jsonl            <- SHA-256 chained CAN frame log
    anomaly_alerts.jsonl            <- IDS + crypto-logger alerts
  deliverables/
    attack_dataset.csv              <- Structured dataset (Paper 1 format)
    attack_dataset.xlsx             <- Same data in Excel
    candump_normal_traffic.log      <- candump-format normal capture
    candump_attack_traffic.log      <- candump-format attack capture
```

---

## 5. Dataset Schema -- attack_dataset.csv

| Column | Type | Description |
|--------|------|-------------|
| Attack_ID | String | Unique identifier (ATK-001 to ATK-NNN) |
| Attack_Type | String | Human-readable attack name |
| Date | Date (YYYY-MM-DD) | Date of attack |
| Timestamp | Time (HH:MM:SS UTC) | Time of attack |
| Source_IP_or_BT_MAC | String | Attacker IP address or Bluetooth MAC |
| Attack_Vector | String | How the attack was delivered |
| CAN_Message_ID | String | Hexadecimal CAN arbitration ID |
| Payload_Hex | String | 8-byte CAN data payload in hex |
| Duration_seconds | Integer | Estimated attack duration in seconds |
| Target_Vehicle_Subsystem | String | ECU / module targeted |
| Severity | Enum | CRITICAL / HIGH / MEDIUM |
| Injection_Status | Enum | INJECTED / SIMULATED / FAILED |
| Description | String | Human-readable attack description |
# Proposed Vehicle Cyber Forensics Framework

> **Project**: Crime-to-Courtroom Automotive Forensics Framework
> **Institution**: PES University | Digital Forensics Lab
> **Authors**: Shreyansh Subham (PES1UG23AM294), Vinaya P (PES1UG23CS)
> **Supervisor**: Dr. Sapna V
> **Date**: 2026-06-24

---

## Abstract

Modern vehicles are software-defined, network-connected systems containing
multiple Electronic Control Units (ECUs) communicating over the Controller
Area Network (CAN) bus. The CAN protocol was designed for reliability, not
security -- it has no authentication, no encryption, and no access control.

This document proposes a Vehicle Cyber Forensics Framework -- a structured
methodology for collecting, preserving, analysing, and presenting digital
evidence from CAN bus attacks in a legally admissible and forensically sound manner.

---

## 1. Framework Architecture

```
+----------------------------------------------------------+
|  LAYER 5 -- Legal Presentation (Court-Ready Report)      |
|           forensic_report.txt + artefact inventory       |
+----------------------------------------------------------+
|  LAYER 4 -- Attribution Engine                           |
|           Correlate: CAN <-> Bluetooth <-> GPS <-> IP    |
+----------------------------------------------------------+
|  LAYER 3 -- Anomaly Detection (ML-IDS)                   |
|           PyTorch Autoencoder -> MSE anomaly score       |
+----------------------------------------------------------+
|  LAYER 2 -- Tamper-Evident Logging                       |
|           SHA-256 hash chain (forensic_chain.jsonl)      |
+----------------------------------------------------------+
|  LAYER 1 -- Evidence Collection                          |
|           CAN capture + attack logs + BT + GPS + IP      |
+----------------------------------------------------------+
```

---

## 2. Attack Attribution

### 2.1 Evidence Supporting Attribution

| Evidence Source | What it Identifies | Strength |
|---|---|---|
| attack_log.jsonl -- attacker_ip | Remote attacker IP address | Strong (subpoena ISP) |
| infotainment.db -- BT pairing table | Bluetooth MAC of proximity attacker | Strong (device-unique) |
| forensic_chain.jsonl -- entry_hash | Proves log was not tampered | Unbreakable |
| anomaly_alerts.jsonl -- timestamp | Exact moment of attack | High precision |
| GPS coordinates in report | Physical location during attack | Corroborating |

### 2.2 Attribution Workflow

1. Identify attack frame in forensic_chain.jsonl (payload matches fingerprint)
2. Cross-reference timestamp with attack_log.jsonl to find source IP or BT MAC
3. Query infotainment.db for BT devices connected within +/-5 min of attack
4. Map GPS coordinates to establish vehicle location and proximity
5. Run hash-chain verification to prove the log is unmodified
6. Generate forensic_report.txt for court submission

---

## 3. Timeline Reconstruction

The framework reconstructs attack timelines by correlating four time-stamped streams:

| Stream | File | Granularity |
|---|---|---|
| CAN bus frames | forensic_chain.jsonl | Microsecond |
| Attack commands | attack_log.jsonl | Millisecond |
| IDS detections | anomaly_alerts.jsonl | Millisecond |
| System events | infotainment.db events table | Second |

All four streams share a common UTC timestamp, enabling precise
reconstruction without ambiguity.

Example reconstruction (deploy_airbags):

```
14:17:46 - OnePlus 11R connects via Bluetooth         [infotainment.db]
14:20:16 - Unknown BLE device scanned                 [infotainment.db]
14:21:41 - attack_log: BT MAC DE:AD:BE:EF:CA:FE active
14:21:46 - forensic_chain: CAN 0x100 FFAA...01 injected (door unlock)
14:21:54 - forensic_chain: CAN 0x300 01C0FFEE...03 injected (engine start)
14:22:01 - forensic_chain: CAN 0x200 DEADFFFF...02 injected  <- CRITICAL
14:22:01 - anomaly_alerts: CRITICAL BT_ATTACK:deploy_airbags
14:22:46 - infotainment.db: Vehicle safety self-test triggered
```

---

## 4. Incident Investigation Procedure

### Step 1 -- Secure the Scene
- Do not switch off vehicle ignition (volatile RAM may hold attack state)
- Photograph all Bluetooth devices visible on the head-unit
- Note GPS location at time of incident

### Step 2 -- Extract Evidence (in order of volatility)
1. Capture live CAN bus traffic with candump before ECU reset
2. Image the infotainment head-unit storage (SQLite DB, logs)
3. Export OBD-II Diagnostic Trouble Codes (DTCs)
4. Preserve Bluetooth pairing history from head-unit
5. Download telematics/OTA update logs if connected car

### Step 3 -- Hash and Seal All Evidence
- Compute SHA-256 of every extracted file before analysis
- Store originals in write-protected, tamper-evident container
- Document chain of custody (who handled, when, where)

### Step 4 -- Analyse
- Load CAN captures into the Crime-to-Courtroom forensic pipeline
- Run ML-IDS to score all frames against trained normal baseline
- Match flagged frames against attack fingerprint catalogue
- Correlate with Bluetooth, GPS, and infotainment logs

### Step 5 -- Report
- Generate forensic_report.txt via attribution engine
- Append artefact inventory and hash-chain integrity statement
- Submit alongside raw evidence files and dataset documentation

---

## 5. Evidence Preservation

### 5.1 Cryptographic Hash Chain
Every CAN frame stored with:

```
entry_hash[n] = SHA256(entry_hash[n-1] + timestamp + can_id + data)
```

Any modification to any frame causes all subsequent hashes to be invalid.

### 5.2 Artefact Inventory
Every file is catalogued with path, format, content, and forensic value
(see forensic_artefact_inventory.md).

### 5.3 Structured Attack Dataset
All attack events exported to attack_dataset.csv -- machine-readable,
human-readable, suitable for statistical analysis and expert witness testimony.

---

## 6. Limitations and Future Work

| Limitation | Future Solution |
|---|---|
| Simulation-only (no real vehicle hardware) | Partner with automotive OEM for real ECU testbed |
| CAN only (not CAN-FD, Ethernet, LIN) | Extend to modern automotive bus architectures |
| IP attribution requires ISP cooperation | Add geolocation and ASN enrichment |
| Bluetooth attribution requires proximity | Integrate RSSI trilateration for distance estimation |
| No live PCAP files | Integrate scapy for live PCAP generation on Linux |
| Single-vehicle scenario | Extend to fleet-level anomaly correlation |

---

## 7. Conclusion

The Crime-to-Courtroom framework demonstrates that a complete, forensically
sound Vehicle Cyber Forensics pipeline can be built from open-source tools.
By combining cryptographic evidence preservation, machine learning intrusion
detection, multi-source attribution, and structured reporting, the framework
transforms raw CAN traffic data into court-admissible digital evidence.

The key contribution is the hash-chain log combined with ML-IDS: together
they prove THAT an attack happened (IDS detection) and THAT the proof cannot
be fabricated after the fact (hash chain integrity). This combination directly
addresses the two primary challenges of digital forensics: authenticity and integrity.
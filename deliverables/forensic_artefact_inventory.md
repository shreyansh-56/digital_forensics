# Forensic Artefact Inventory

> **Project**: Crime-to-Courtroom Automotive Forensics Framework
> **Case Reference**: VEH-CYBER-20260611-001
> **Institution**: PES University | Digital Forensics Lab
> **Investigator**: Shreyansh Subham (PES1UG23AM294)
> **Generated**: 2026-06-24 08:26:56 UTC

---

## Artefact Catalogue

| Art. ID | File Path | Format | Category | Forensic Value |
|---------|-----------|--------|----------|----------------|
| ART-001 | `forensic_logs/attack_log.jsonl` | JSONL | Attack Events | IP attribution, attack sequencing, command-level evidence |
| ART-002 | `forensic_logs/forensic_chain.jsonl` | JSONL | CAN Frame Log | Evidence integrity, chain of custody, courtroom admissibility |
| ART-003 | `forensic_logs/anomaly_alerts.jsonl` | JSONL | IDS Alerts | Intrusion evidence, detection timestamp, cross-correlation |
| ART-004 | `forensic_logs/infotainment_log.txt` | Text | Infotainment Events | Bluetooth attribution, driver-action exclusion, timeline anchor |
| ART-005 | `database/infotainment.db` | SQLite | Infotainment DB | Suspect device identification, location evidence, full timeline |
| ART-006 | `data/normal_can_traffic.csv` | CSV | Training Dataset | Baseline comparison, IDS validation, anomaly proof |
| ART-007 | `models/ids_autoencoder.pth` | Binary | Trained IDS Model | IDS credibility, expert witness support, reproducibility |
| ART-008 | `models/anomaly_threshold.txt` | Text | IDS Threshold | IDS calibration evidence, false-positive/negative analysis |
| ART-009 | `reports/forensic_report.txt` | Text | Forensic Report | Incident summary, suspect attribution, legal presentation |
| ART-010 | `deliverables/attack_dataset.csv` | CSV | Attack Dataset | Research dataset, statistical analysis, publication evidence |
| ART-011 | `deliverables/candump_normal_traffic.log` | Text | Normal candump Log | Normal traffic baseline, tool interoperability |
| ART-012 | `deliverables/candump_attack_traffic.log` | Text | Attack candump Log | Attack traffic evidence, Wireshark/SavvyCAN compatible |

---

## Detailed Artefact Descriptions

### ART-001 -- Attack Events
- **File**: `forensic_logs/attack_log.jsonl`
- **Format**: JSONL
- **Description**: Records every CAN attack command with timestamp, attacker IP, CAN ID, payload, and injection status
- **Forensic Value**: IP attribution, attack sequencing, command-level evidence

### ART-002 -- CAN Frame Log
- **File**: `forensic_logs/forensic_chain.jsonl`
- **Format**: JSONL
- **Description**: SHA-256 hash-chained log of every CAN frame; tamper-evident -- modification breaks the chain
- **Forensic Value**: Evidence integrity, chain of custody, courtroom admissibility

### ART-003 -- IDS Alerts
- **File**: `forensic_logs/anomaly_alerts.jsonl`
- **Format**: JSONL
- **Description**: ML-IDS and crypto-logger alerts with reconstruction MSE, threshold, severity, and entry hash
- **Forensic Value**: Intrusion evidence, detection timestamp, cross-correlation

### ART-004 -- Infotainment Events
- **File**: `forensic_logs/infotainment_log.txt`
- **Format**: Text
- **Description**: Head-unit event log: Bluetooth connections, warnings, CAN anomalies correlated with system time
- **Forensic Value**: Bluetooth attribution, driver-action exclusion, timeline anchor

### ART-005 -- Infotainment DB
- **File**: `database/infotainment.db`
- **Format**: SQLite
- **Description**: BT device pairings, GPS tracks, and event entries mirroring a real vehicle head-unit database
- **Forensic Value**: Suspect device identification, location evidence, full timeline

### ART-006 -- Training Dataset
- **File**: `data/normal_can_traffic.csv`
- **Format**: CSV
- **Description**: 15,000-row normal CAN traffic dataset used to train the IDS; establishes normality baseline
- **Forensic Value**: Baseline comparison, IDS validation, anomaly proof

### ART-007 -- Trained IDS Model
- **File**: `models/ids_autoencoder.pth`
- **Format**: Binary
- **Description**: Autoencoder weights trained on normal CAN traffic; defines what normal looks like for anomaly scoring
- **Forensic Value**: IDS credibility, expert witness support, reproducibility

### ART-008 -- IDS Threshold
- **File**: `models/anomaly_threshold.txt`
- **Format**: Text
- **Description**: 95th-percentile reconstruction MSE; frames above this value are flagged as anomalies
- **Forensic Value**: IDS calibration evidence, false-positive/negative analysis

### ART-009 -- Forensic Report
- **File**: `reports/forensic_report.txt`
- **Format**: Text
- **Description**: Court-ready report correlating CAN anomalies, BT attribution, GPS location, IDS alerts, and custody
- **Forensic Value**: Incident summary, suspect attribution, legal presentation

### ART-010 -- Attack Dataset
- **File**: `deliverables/attack_dataset.csv`
- **Format**: CSV
- **Description**: Structured dataset with all 7 attack types, IDs, timestamps, source IPs, CAN IDs, payloads, subsystems
- **Forensic Value**: Research dataset, statistical analysis, publication evidence

### ART-011 -- Normal candump Log
- **File**: `deliverables/candump_normal_traffic.log`
- **Format**: Text
- **Description**: candump-format CAN dump of 500 normal frames for labelled dataset comparison
- **Forensic Value**: Normal traffic baseline, tool interoperability

### ART-012 -- Attack candump Log
- **File**: `deliverables/candump_attack_traffic.log`
- **Format**: Text
- **Description**: candump-format CAN dump of the full attack sequence with interleaved normal frames
- **Forensic Value**: Attack traffic evidence, Wireshark/SavvyCAN compatible

---

## Evidence Integrity Statement

The primary evidence file (ART-002) is protected by a SHA-256 hash chain.
Each entry: `entry_hash = SHA256(prev_hash + timestamp + can_id + data_hex)`
Any modification causes all subsequent hashes to be invalid -- mathematically detectable.

## Artefact Cross-Reference: Attack Attribution

| Evidence Layer | Artefact IDs | What it proves |
|---|---|---|
| CAN bus attack proof | ART-002, ART-003, ART-010 | Specific CAN frames were injected |
| Attacker identity | ART-001, ART-005 | IP address and Bluetooth MAC of attacker |
| Location | ART-005, ART-009 | GPS coordinates during attack |
| Timeline | ART-001, ART-004, ART-009 | Exact sequence and timestamps |
| Tampering-proof | ART-002 | Log cannot be modified after the fact |
| Vehicle impact | ART-004, ART-009 | Vehicle behavior changed as a result |
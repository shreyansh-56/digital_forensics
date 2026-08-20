# Attack Fingerprint Catalogue

> **Project**: Crime-to-Courtroom Automotive Forensics Framework
> **Institution**: PES University | Digital Forensics Lab
> **Author**: Shreyansh Subham (PES1UG23AM294)
> **Generated**: 2026-06-24 08:26:56 UTC

---

## Summary Table

| FP ID  | Attack Name            | CAN ID  | Severity | Magic Bytes                    |
|--------|------------------------|---------|----------|--------------------------------|
| FP-001 | Door Unlock / Lock     | `0x100` | MEDIUM   | `0xFF 0xAA (unlock) / 0xFF 0x00 (lock)` |
| FP-002 | Remote Engine Start    | `0x300` | HIGH     | `0xC0 0xFF 0xEE` |
| FP-003 | Remote Engine Stop     | `0x300` | HIGH     | `0xFF 0xEE` |
| FP-004 | Airbag Deployment      | `0x200` | CRITICAL | `0xDE 0xAD (DEAD)` |
| FP-005 | Brake System Disable   | `0x160` | CRITICAL | `0xBB 0xAD 0xC0 0xDE (BADCODE)` |
| FP-006 | Speed Sensor Spoofing  | `0x0B0` | HIGH     | `0xFF 0xFF` |

---

## FP-001 -- Door Unlock / Lock

| Field | Value |
|---|---|
| **CAN Message ID** | `0x100` |
| **Payload Pattern** | `FF AA xx xx xx xx xx 01  (unlock) / FF 00 xx xx xx xx xx 01  (lock)` |
| **DLC (bytes)** | 8 |
| **Attack Frequency** | 1 frame / event (non-periodic) |
| **Normal Frequency at this ID** | N/A -- 0x100 absent in normal traffic |
| **Magic / Distinguishing Bytes** | 0xFF 0xAA (unlock) / 0xFF 0x00 (lock) at offset 0-1 |
| **Target Subsystem** | Body Control Module (BCM) |
| **Severity** | **MEDIUM** |
| **Behavioral Indicator** | Door opens/closes without key fob; BCM logs anomalous event |
| **Detection Method** | Payload magic-byte match; CAN ID 0x100 not in normal traffic whitelist |

---

## FP-002 -- Remote Engine Start

| Field | Value |
|---|---|
| **CAN Message ID** | `0x300` |
| **Payload Pattern** | `01 C0 FF EE xx xx xx 03` |
| **DLC (bytes)** | 8 |
| **Attack Frequency** | 1 frame / event (non-periodic) |
| **Normal Frequency at this ID** | N/A -- 0x300 absent in normal traffic |
| **Magic / Distinguishing Bytes** | 0xC0 0xFF 0xEE at offset 1-3 |
| **Target Subsystem** | Engine Control Unit (ECU) |
| **Severity** | **HIGH** |
| **Behavioral Indicator** | Engine starter engages without key; ignition telemetry shows no driver action |
| **Detection Method** | Known-attack payload match; ECU remote-start without driver present flag |

---

## FP-003 -- Remote Engine Stop

| Field | Value |
|---|---|
| **CAN Message ID** | `0x300` |
| **Payload Pattern** | `00 00 FF EE xx xx xx 03` |
| **DLC (bytes)** | 8 |
| **Attack Frequency** | 1 frame / event (non-periodic) |
| **Normal Frequency at this ID** | N/A -- 0x300 absent in normal traffic |
| **Magic / Distinguishing Bytes** | 0xFF 0xEE at offset 2-3 (bytes 0-1 differ from start: 00 00 vs 01 C0) |
| **Target Subsystem** | Engine Control Unit (ECU) |
| **Severity** | **HIGH** |
| **Behavioral Indicator** | Engine stalls mid-drive without driver input; hazardous at speed |
| **Detection Method** | Payload differs from start_engine by leading bytes; known-attack table match |

---

## FP-004 -- Airbag Deployment

| Field | Value |
|---|---|
| **CAN Message ID** | `0x200` |
| **Payload Pattern** | `DE AD FF FF xx xx xx 02` |
| **DLC (bytes)** | 8 |
| **Attack Frequency** | 1 frame / event (one-shot) |
| **Normal Frequency at this ID** | N/A -- 0x200 absent in normal traffic (collision-only) |
| **Magic / Distinguishing Bytes** | 0xDE 0xAD (DEAD) at offset 0-1 -- highly distinctive |
| **Target Subsystem** | Supplemental Restraint System (SRS) / Airbag Module |
| **Severity** | **CRITICAL** |
| **Behavioral Indicator** | Airbag deploys without collision; SRS warning light; potential driver injury |
| **Detection Method** | DEAD magic bytes trivially identifiable; IDS raises CRITICAL alert |

---

## FP-005 -- Brake System Disable

| Field | Value |
|---|---|
| **CAN Message ID** | `0x160` |
| **Payload Pattern** | `BB AD C0 DE xx xx xx 04` |
| **DLC (bytes)** | 8 |
| **Attack Frequency** | 1 frame / event (non-periodic) |
| **Normal Frequency at this ID** | N/A -- 0x160 absent in normal traffic |
| **Magic / Distinguishing Bytes** | 0xBB 0xAD 0xC0 0xDE (BADCODE) at offset 0-3 |
| **Target Subsystem** | Anti-lock Braking System (ABS) / ESC |
| **Severity** | **CRITICAL** |
| **Behavioral Indicator** | ABS/ESC deactivated; brake pedal functional but anti-lock disengaged |
| **Detection Method** | BADCODE payload signature; 0x160 not in normal whitelist; BLE proximity correlates attacker |

---

## FP-006 -- Speed Sensor Spoofing

| Field | Value |
|---|---|
| **CAN Message ID** | `0x0B0` |
| **Payload Pattern** | `FF FF xx xx xx xx xx 05` |
| **DLC (bytes)** | 8 |
| **Attack Frequency** | 10 Hz (sustained, mimics normal speed messages) |
| **Normal Frequency at this ID** | 0x0B0 normally at ~5-10 Hz with dynamic values (0x00-0xFA range) |
| **Magic / Distinguishing Bytes** | 0xFF 0xFF at offset 0-1 (max saturation -- statistically anomalous) |
| **Target Subsystem** | Vehicle Speed Sensor (VSS) / ADAS / Cruise Control |
| **Severity** | **HIGH** |
| **Behavioral Indicator** | Speedometer reads 255 km/h regardless of actual speed; ADAS/cruise malfunctions |
| **Detection Method** | Statistical outlier: 0xFFFF never in normal 15,000-frame training set; IDS MSE spike |

---

## CAN ID Whitelist Analysis

All six attack CAN IDs (0x100, 0x160, 0x200, 0x300) are absent from normal
CAN traffic. CAN ID 0x0B0 is shared; differentiation requires payload analysis.

```
Normal CAN IDs (whitelist):
  0x0A0 TRANSMISSION    0x0B0 VEHICLE_SPEED   0x0C0 ENGINE_RPM
  0x0D0 THROTTLE        0x0E0 BRAKE_PRESSURE  0x0F0 STEERING_ANGLE
  0x110 CLIMATE_CTRL    0x120 INFOTAINMENT    0x130 BATTERY_VOLTAGE
  0x140 FUEL_LEVEL

Attack CAN IDs (not in whitelist -- immediate flag):
  0x100 DOOR_CONTROL    0x160 BRAKE_CTRL      0x200 AIRBAG_CTRL
  0x300 ENGINE_REMOTE
```
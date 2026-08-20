# Paper 1 Deliverables -- Vehicle Cyber Forensics

> **Project**: Crime-to-Courtroom Automotive Forensics Framework
> **Institution**: PES University | Digital Forensics Lab
> **Authors**: Shreyansh Subham (PES1UG23AM294), Vinaya P (PES1UG23CS)
> **Supervisor**: Dr. Sapna V
> **Generated**: 2026-06-24 08:26:56 UTC

---

## Folder Structure

```
deliverables/
  README.md                             <- THIS FILE (submission index)
  attack_dataset.csv                    <- Deliverable 1 (required CSV)
  attack_dataset.xlsx                   <- Deliverable 1 (Excel, colour-coded)
  candump_normal_traffic.log            <- Deliverable 2 (candump normal)
  candump_attack_traffic.log            <- Deliverable 2 (candump attack)
  attack_timelines/                     <- Deliverable 3 (one per attack)
    timeline_unlock_door.txt
    timeline_start_engine.txt
    timeline_deploy_airbags.txt
    timeline_disable_brakes.txt
    timeline_spoof_speed.txt
  attack_fingerprints.md                <- Deliverable 4 (signature catalogue)
  forensic_artefact_inventory.md        <- Deliverable 5 (artefact catalogue)
  dataset_documentation.md              <- Deliverable 6 (dataset description)
  forensic_framework_proposal.md        <- Deliverable 7 (framework proposal)
```

---

## Deliverable Mapping to Paper 1 Requirements

| # | Paper 1 Requirement | File(s) |
|---|---|---|
| 1 | Attack Dataset (CSV/Excel) | `attack_dataset.csv`, `attack_dataset.xlsx` |
| 2 | CAN Traffic Collection | `candump_normal_traffic.log`, `candump_attack_traffic.log` |
| 3 | Attack Timeline Reconstruction | `attack_timelines/*.txt` |
| 4 | Attack Fingerprinting | `attack_fingerprints.md` |
| 5 | Forensic Artefact Identification | `forensic_artefact_inventory.md` |
| 6 | Dataset Documentation | `dataset_documentation.md` |
| 7 | Forensic Framework Suggestions | `forensic_framework_proposal.md` |

All underlying evidence files are in the parent crime_to_courtroom/ project.
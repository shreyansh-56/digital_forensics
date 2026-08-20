"""
===========================================================================
 FORENSIC DATA RESET SCRIPT
 reset_forensic_data.py
===========================================================================
 Wipes all forensic logs, the infotainment database, and the final report
 so you can start fresh with a clean slate.

 Usage:
   python reset_forensic_data.py               # interactive confirmation
   python reset_forensic_data.py --force       # skip confirmation

 What gets deleted:
   • forensic_logs/forensic_chain.jsonl        (crypto hash chain)
   • forensic_logs/anomaly_alerts.jsonl        (IDS alerts)
   • forensic_logs/attack_log.jsonl            (Flask attack log)
   • database/infotainment.db                  (infotainment database)
   • reports/forensic_report.txt               (final report)

 What stays:
   • models/                                   (trained IDS model)
   • data/normal_can_traffic.csv               (training data)

===========================================================================
"""

import sys
import argparse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from config import (
    CRYPTO_LOG_FILE, ANOMALY_LOG_FILE, LOGS_DIR,
    INFOTAINMENT_DB, FINAL_REPORT
)


def reset_forensic_data(force: bool = False) -> None:
    files_to_delete = [
        CRYPTO_LOG_FILE,
        ANOMALY_LOG_FILE,
        LOGS_DIR / "attack_log.jsonl",
        INFOTAINMENT_DB,
        FINAL_REPORT,
    ]

    existing = [f for f in files_to_delete if f.exists()]

    if not existing:
        print("\n[RESET] ✓ All forensic data is already clean (no files found).\n")
        return

    print("\n" + "═" * 70)
    print(" FORENSIC DATA RESET")
    print("═" * 70)
    print("\nThe following files will be DELETED:\n")
    for f in existing:
        size = f.stat().st_size if f.is_file() else 0
        print(f"  • {f.relative_to(Path.cwd())}  ({size:,} bytes)")

    print("\n" + "─" * 70)
    print("  Models and training data will NOT be touched.")
    print("─" * 70)

    if not force:
        print("\nThis action CANNOT be undone.")
        response = input("Continue? [y/N]: ").strip().lower()
        if response not in ("y", "yes"):
            print("\n[RESET] Aborted.\n")
            return

    print()
    deleted_count = 0
    for f in existing:
        try:
            f.unlink()
            print(f"[RESET] ✓ Deleted {f.relative_to(Path.cwd())}")
            deleted_count += 1
        except Exception as e:
            print(f"[RESET] ✗ Failed to delete {f.relative_to(Path.cwd())}: {e}")

    print("\n" + "═" * 70)
    print(f" ✓  RESET COMPLETE — {deleted_count} file(s) deleted")
    print("═" * 70)
    print("\nYou can now run the full pipeline to generate fresh data:")
    print("  python 6_orchestrator\\full_pipeline.py --sim --no-chat")
    print("\nOr simulate individual attacks:")
    print("  python 5_infotainment_forensics\\simulate_bluetooth_attack.py")
    print("  python 1_exploit\\flask_attack_server_windows.py")
    print()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Wipe all forensic data and start fresh")
    parser.add_argument(
        "--force", action="store_true",
        help="Skip confirmation prompt")
    args = parser.parse_args()

    reset_forensic_data(force=args.force)

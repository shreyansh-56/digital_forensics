"""
===========================================================================
 STEP 6 — FULL PIPELINE ORCHESTRATOR
 step6_full_pipeline.py
===========================================================================
 Orchestrates all five components into a single automated run.

 Execution order
 ───────────────
 Phase 0  System check (interface, dependencies)
 Phase 1  Start the crypto-logger            (background thread)
 Phase 2  Start the real-time IDS            (background thread)
 Phase 3  Run the exploit simulation         (inject attack frames)
 Phase 4  Wait for logger/IDS to finish
 Phase 5  Verify the cryptographic chain
 Phase 6  Build the infotainment database
 Phase 7  Run the attribution engine → report
 Phase 8  Launch the RAG chatbot             (interactive)

 Usage
 ─────
   python step6_full_pipeline.py              # full interactive run
   python step6_full_pipeline.py --no-chat    # skip RAG chatbot
   python step6_full_pipeline.py --sim        # force simulation mode

===========================================================================
"""

import sys
import time
import signal
import argparse
import threading
import subprocess
import importlib
import textwrap
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

# Add each module subdirectory so step-named imports resolve correctly
_root = Path(__file__).parent.parent
for _sub in ["1_exploit", "2_crypto_logger", "3_ml_ids",
             "4_rag_analysis", "5_infotainment_forensics"]:
    sys.path.insert(0, str(_root / _sub))

# Import sub-modules under the names the pipeline uses
import importlib as _il
import sys as _sys
step2_crypto_logger      = _il.import_module("crypto_can_logger")
step3c_realtime_ids      = _il.import_module("realtime_ids")
step3a_generate_training_data = _il.import_module("generate_training_data")
step3b_train_ids_model   = _il.import_module("train_ids_model")
step4_rag_forensic_chatbot = _il.import_module("forensic_rag_chatbot")
step5a_populate_infotainment = _il.import_module("populate_infotainment_db")
step5b_infotainment_forensics = _il.import_module("forensic_query_engine")
step1_exploit_server     = _il.import_module("flask_attack_server")

# Register under step-prefixed names so inline `import stepX_...` calls work
_sys.modules["step2_crypto_logger"]           = step2_crypto_logger
_sys.modules["step3c_realtime_ids"]           = step3c_realtime_ids
_sys.modules["step3a_generate_training_data"] = step3a_generate_training_data
_sys.modules["step3b_train_ids_model"]        = step3b_train_ids_model
_sys.modules["step4_rag_forensic_chatbot"]    = step4_rag_forensic_chatbot
_sys.modules["step5a_populate_infotainment"]  = step5a_populate_infotainment
_sys.modules["step5b_infotainment_forensics"] = step5b_infotainment_forensics
_sys.modules["step1_exploit_server"]          = step1_exploit_server

from config import (
    CAN_INTERFACE, SIMULATION_MODE, LOGS_DIR, MODELS_DIR,
    CRYPTO_LOG_FILE, ANOMALY_LOG_FILE, MODEL_FILE,
    SCALER_FILE, THRESHOLD_FILE, INFOTAINMENT_DB,
)

_stop_event = threading.Event()


# ════════════════════════════════════════════════════════════════════════════════
#  PRETTY PRINT HELPERS
# ════════════════════════════════════════════════════════════════════════════════

def _banner(title: str) -> None:
    width = 65
    print(f"\n{'═' * width}")
    print(f"  {title}")
    print(f"{'═' * width}")


def _step(n: int, label: str) -> None:
    print(f"\n[PIPELINE] ── Phase {n}: {label}")


def _ok(msg: str)   -> None: print(f"[PIPELINE] ✓ {msg}")
def _warn(msg: str) -> None: print(f"[PIPELINE] ⚠  {msg}")
def _err(msg: str)  -> None: print(f"[PIPELINE] ✗ {msg}")


# ════════════════════════════════════════════════════════════════════════════════
#  PHASE 0 — SYSTEM CHECK
# ════════════════════════════════════════════════════════════════════════════════

def phase0_system_check(force_sim: bool) -> bool:
    _banner("Phase 0 — System Check")

    issues = []

    # CAN interface
    try:
        import can
        bus = can.interface.Bus(channel=CAN_INTERFACE, bustype="socketcan")
        bus.shutdown()
        _ok(f"CAN interface '{CAN_INTERFACE}' is up.")
        can_ok = True
    except Exception as e:
        _warn(f"CAN interface unavailable ({e}). Simulation mode will be used.")
        can_ok = False

    if force_sim or not can_ok:
        import config as cfg
        cfg.SIMULATION_MODE = True
        _ok("SIMULATION_MODE = True")

    # PyTorch
    try:
        import torch
        _ok(f"PyTorch {torch.__version__} detected.")
    except ImportError:
        issues.append("PyTorch not installed (pip install torch)")

    # Model artefacts
    missing_models = [p for p in [MODEL_FILE, SCALER_FILE, THRESHOLD_FILE]
                      if not p.exists()]
    if missing_models:
        _warn(f"IDS model artefacts missing — will train automatically.")

    if issues:
        for i in issues:
            _err(i)
        return False

    _ok("System check passed.")
    return True


# ════════════════════════════════════════════════════════════════════════════════
#  PHASE 1 — CRYPTO LOGGER  (background thread)
# ════════════════════════════════════════════════════════════════════════════════

def phase1_start_logger() -> threading.Thread:
    _banner("Phase 1 — Cryptographic Hash-Chain Logger")

    # Clear existing logs
    CRYPTO_LOG_FILE.open("w").close()
    ANOMALY_LOG_FILE.open("w").close()
    _ok("Forensic log files cleared for fresh run.")

    import step2_crypto_logger as logger_mod

    def _run():
        logger_mod._running = True
        import config as _cfg
        if _cfg.SIMULATION_MODE or not logger_mod.CAN_AVAILABLE:
            logger_mod._listen_simulation()
        else:
            logger_mod._listen_real()

    t = threading.Thread(target=_run, name="CryptoLogger", daemon=True)
    t.start()
    _ok("Crypto-logger started in background thread.")
    return t


# ════════════════════════════════════════════════════════════════════════════════
#  PHASE 2 — REAL-TIME IDS  (background thread)
# ════════════════════════════════════════════════════════════════════════════════

def phase2_start_ids() -> threading.Thread | None:
    _banner("Phase 2 — Real-Time ML Intrusion Detection System")

    missing = [p for p in [MODEL_FILE, SCALER_FILE, THRESHOLD_FILE]
               if not p.exists()]
    if missing:
        _warn("IDS artefacts not found — training model now …")
        _train_ids_blocking()

    try:
        import step3c_realtime_ids as ids_mod
        ids_mod._running = True

        model, scaler, threshold = ids_mod._load_model()

        def _run():
            import config as _cfg
            if _cfg.SIMULATION_MODE or not ids_mod.CAN_AVAILABLE:
                ids_mod._listen_simulation(model, scaler, threshold)
            else:
                ids_mod._listen_real(model, scaler, threshold)

        t = threading.Thread(target=_run, name="RealtimeIDS", daemon=True)
        t.start()
        _ok("Real-time IDS started in background thread.")
        return t
    except Exception as e:
        _warn(f"Could not start IDS: {e}")
        return None


def _train_ids_blocking():
    """Generate data and train the autoencoder synchronously."""
    _step(99, "Generating training data …")
    import step3a_generate_training_data as gen
    gen.generate_dataset()

    _step(99, "Training IDS autoencoder …")
    import step3b_train_ids_model as trainer
    trainer.main()


# ════════════════════════════════════════════════════════════════════════════════
#  PHASE 3 — EXPLOIT SIMULATION
# ════════════════════════════════════════════════════════════════════════════════

def phase3_run_exploit() -> None:
    _banner("Phase 3 — CAN Bus Exploit Simulation")

    import config as cfg
    from config import ATTACK_IDS, ATTACK_PAYLOADS, ATTACK_DESCRIPTIONS
    from step1_exploit_server import _inject_can_frame, _log_attack_event

    import datetime as dt

    attacks = [
        ("unlock_door",    ATTACK_IDS["DOOR_CONTROL"],   2.0),
        ("start_engine",   ATTACK_IDS["ENGINE_REMOTE"],  3.0),
        ("deploy_airbags", ATTACK_IDS["AIRBAG_CONTROL"], 2.5),
        ("stop_engine",    ATTACK_IDS["ENGINE_REMOTE"],  2.0),
        ("spoof_speed",    ATTACK_IDS["SPEED_SENSOR"],   2.0),   # ← NEW
    ]

    print("\n  Simulating remote attacker injecting CAN frames …\n")
    for cmd, can_id, delay in attacks:
        time.sleep(delay)
        payload = ATTACK_PAYLOADS[cmd]
        ok      = _inject_can_frame(can_id, payload)
        status  = "INJECTED" if ok else "FAILED"

        event = {
            "timestamp":        dt.datetime.utcnow().isoformat() + "Z",
            "attacker_ip":      "203.0.113.42",   # RFC-5737 test address
            "user_agent":       "PipelineSimulator/1.0",
            "command":          cmd,
            "can_id":           f"0x{can_id:03X}",
            "payload_hex":      payload.hex(),
            "description":      ATTACK_DESCRIPTIONS[cmd],
            "injection_status": status,
        }
        _log_attack_event(event)
        print(f"  ⚡ {cmd:<20} → CAN 0x{can_id:03X} | {status}")

    _ok("Exploit simulation complete.")


# ════════════════════════════════════════════════════════════════════════════════
#  PHASE 4 — WAIT FOR LOGGER / IDS TO DRAIN
# ════════════════════════════════════════════════════════════════════════════════

def phase4_wait(logger_thread: threading.Thread,
                ids_thread: threading.Thread | None,
                wait_s: int = 8) -> None:
    _banner(f"Phase 4 — Waiting {wait_s}s for background threads to flush …")
    for i in range(wait_s, 0, -1):
        print(f"\r  {i}s remaining …", end="", flush=True)
        time.sleep(1)
    print("\r  Background threads flushed.              ")
    _ok("Threads drained.")


# ════════════════════════════════════════════════════════════════════════════════
#  PHASE 5 — CHAIN VERIFICATION
# ════════════════════════════════════════════════════════════════════════════════

def phase5_verify_chain() -> bool:
    _banner("Phase 5 — Cryptographic Chain Verification")
    from step2_crypto_logger import verify_chain
    result = verify_chain()
    if result["valid"]:
        _ok(f"Chain INTACT — {result['total']} entries verified.")
    else:
        _err(f"Chain BROKEN at seq={result['first_broken']}!")
    return result["valid"]


# ════════════════════════════════════════════════════════════════════════════════
#  PHASE 6 — INFOTAINMENT DATABASE
# ════════════════════════════════════════════════════════════════════════════════

def phase6_build_infotainment_db() -> None:
    _banner("Phase 6 — Infotainment Database")
    if INFOTAINMENT_DB.exists():
        _warn(f"Database exists ({INFOTAINMENT_DB}). Re-creating …")
        INFOTAINMENT_DB.unlink()
    from step5a_populate_infotainment import build_database
    build_database()


# ════════════════════════════════════════════════════════════════════════════════
#  PHASE 7 — ATTRIBUTION & REPORT
# ════════════════════════════════════════════════════════════════════════════════

def phase7_attribution() -> str:
    _banner("Phase 7 — Forensic Attribution & Report Generation")
    from step5b_infotainment_forensics import run_attribution
    return run_attribution()


# ════════════════════════════════════════════════════════════════════════════════
#  PHASE 8 — RAG CHATBOT  (optional)
# ════════════════════════════════════════════════════════════════════════════════

def phase8_rag_chatbot() -> None:
    _banner("Phase 8 — Forensic RAG Chatbot (LlamaIndex + Ollama)")
    print(textwrap.dedent("""
      The chatbot will let you ask plain-English questions about the
      forensic evidence just collected. Type 'exit' to quit.

      Prerequisites for full LLM mode:
        1. Install Ollama  (https://ollama.com)
        2. ollama pull phi3:mini
        3. ollama serve          (in a separate terminal)

      Without Ollama the chatbot falls back to keyword search.
    """))
    input("  Press ENTER to launch the chatbot …")
    from step4_rag_forensic_chatbot import run_chatbot
    run_chatbot()


# ════════════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ════════════════════════════════════════════════════════════════════════════════

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Crime-to-Courtroom Automotive Cybersecurity Pipeline")
    parser.add_argument("--no-chat",  action="store_true",
                        help="Skip the RAG chatbot (Phase 8)")
    parser.add_argument("--sim",      action="store_true",
                        help="Force simulation mode (no real vcan0 needed)")
    parser.add_argument("--skip-train", action="store_true",
                        help="Skip ML training even if artefacts are missing")
    args = parser.parse_args()

    _banner("CRIME-TO-COURTROOM AUTOMOTIVE CYBERSECURITY FRAMEWORK")
    print(f"  PES University | Digital Forensics Lab")
    print(f"  Run started: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC")

    # ── Phase 0 ─────────────────────────────────────────────────────────────
    ok = phase0_system_check(force_sim=args.sim)
    if not ok:
        _err("System check failed. Aborting.")
        sys.exit(1)

    # ── Phase 1 ─────────────────────────────────────────────────────────────
    logger_thread = phase1_start_logger()
    time.sleep(1)   # let the logger spin up

    # ── Phase 2 ─────────────────────────────────────────────────────────────
    if not args.skip_train:
        ids_thread = phase2_start_ids()
    else:
        ids_thread = None
        _warn("IDS skipped (--skip-train flag).")

    time.sleep(1)

    # ── Phase 3 ─────────────────────────────────────────────────────────────
    phase3_run_exploit()

    # ── Phase 4 ─────────────────────────────────────────────────────────────
    phase4_wait(logger_thread, ids_thread, wait_s=6)

    # ── Phase 5 ─────────────────────────────────────────────────────────────
    phase5_verify_chain()

    # ── Phase 6 ─────────────────────────────────────────────────────────────
    phase6_build_infotainment_db()

    # ── Phase 7 ─────────────────────────────────────────────────────────────
    phase7_attribution()

    # ── Phase 8 ─────────────────────────────────────────────────────────────
    if not args.no_chat:
        phase8_rag_chatbot()

    _banner("PIPELINE COMPLETE")
    print(f"  Forensic log  : {CRYPTO_LOG_FILE}")
    print(f"  Anomaly alerts: {ANOMALY_LOG_FILE}")
    print(f"  Final report  : {Path('reports') / 'forensic_report.txt'}")
    print()


if __name__ == "__main__":
    signal.signal(signal.SIGINT,
                  lambda s, f: (_warn("Interrupted."), sys.exit(0)))
    main()
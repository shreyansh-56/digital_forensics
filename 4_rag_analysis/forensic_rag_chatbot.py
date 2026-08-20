"""
===========================================================================
 STEP 4 — FORENSIC RAG CHATBOT
 step4_rag_forensic_chatbot.py
===========================================================================
 Builds a Retrieval-Augmented Generation (RAG) pipeline over the forensic
 log files produced by Steps 2 and 3.

 Stack:
   • LlamaIndex 0.10+    – document indexing & query engine
   • Ollama phi3:mini     – local LLM (no API key, no internet required)
   • BAAI/bge-small-en   – local embedding model (auto-downloaded)

 The investigator types plain-English questions such as:
   "What anomalies occurred at 14:21:46?"
   "Which commands were injected by IP 10.0.0.5?"
   "Is there forensic evidence of an airbag attack?"

 Prerequisites:
   1. Install Ollama:  https://ollama.com
   2. Pull the model:  ollama pull phi3:mini
   3. Run:             python step4_rag_forensic_chatbot.py

 Fallback mode (no Ollama):
   Activated automatically if Ollama is not reachable.
   Falls back to keyword search + LLM-free structured response.
===========================================================================
"""

import sys
import json
import re
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent.parent))
from config import (
    CRYPTO_LOG_FILE, ANOMALY_LOG_FILE, LOGS_DIR,
    OLLAMA_MODEL, OLLAMA_BASE_URL, EMBED_MODEL,
)

# ── optional heavy imports (gracefully degrade if not installed) ──────────────
try:
    from llama_index.core import (
        VectorStoreIndex, Document, Settings, StorageContext,
    )
    from llama_index.core.node_parser import SentenceSplitter
    from llama_index.llms.ollama import Ollama
    from llama_index.embeddings.huggingface import HuggingFaceEmbedding
    LLAMAINDEX_AVAILABLE = True
except ImportError:
    LLAMAINDEX_AVAILABLE = False
    print("[RAG] llama-index not installed — keyword fallback mode active.")

import requests


# ════════════════════════════════════════════════════════════════════════════════
#  DOCUMENT LOADING  (convert JSONL logs → LlamaIndex Documents)
# ════════════════════════════════════════════════════════════════════════════════

def _load_jsonl_as_text(filepath: Path, tag: str) -> str:
    """
    Convert a JSONL log file into a readable forensic narrative for the LLM.
    Each JSON line becomes a natural-language sentence.
    """
    lines = []
    try:
        with open(filepath, encoding="utf-8") as f:
            for i, raw in enumerate(f):
                entry = json.loads(raw.strip())

                # ── Crypto chain entry ─────────────────────────────────────
                if tag == "CHAIN":
                    flag_str = (f"⚠ FLAGGED: {entry['flag_reason']}"
                                if entry.get("flagged") else "normal")
                    lines.append(
                        f"[{entry['seq']}] {entry['timestamp']} | "
                        f"CAN-ID={entry['can_id']} DLC={entry['dlc']} "
                        f"DATA={entry['data_hex']} | {flag_str} | "
                        f"INTEGRITY-HASH={entry['entry_hash'][-12:]}"
                    )

                # ── Anomaly / IDS alert entry ──────────────────────────────
                elif tag == "ALERT":
                    lines.append(
                        f"[ALERT @ {entry['timestamp']}] "
                        f"Type={entry.get('type','?')} "
                        f"CAN-ID={entry['can_id']} "
                        f"DATA={entry.get('data_hex','?')} "
                        f"Severity={entry.get('severity','?')} "
                        f"Reason={entry.get('flag_reason', entry.get('confidence_pct','?'))}"
                    )

    except FileNotFoundError:
        lines.append(f"[{tag}] Log file not found: {filepath}")
    return "\n".join(lines)


def _prepare_documents() -> list:
    """Build LlamaIndex Document objects from the forensic logs."""
    docs = []

    # Document 1 — full cryptographic chain
    chain_text = _load_jsonl_as_text(CRYPTO_LOG_FILE, "CHAIN")
    docs.append(Document(
        text=chain_text,
        metadata={
            "source": str(CRYPTO_LOG_FILE),
            "type":   "Cryptographic Hash-Chain Ledger",
        }
    ))

    # Document 2 — anomaly / IDS alerts
    alert_text = _load_jsonl_as_text(ANOMALY_LOG_FILE, "ALERT")
    docs.append(Document(
        text=alert_text,
        metadata={
            "source": str(ANOMALY_LOG_FILE),
            "type":   "IDS Anomaly & Crypto-Logger Alert Log",
        }
    ))

    # Document 3 — attack events from Flask server (if present)
    attack_log = LOGS_DIR / "attack_log.jsonl"
    if attack_log.exists():
        docs.append(Document(
            text=_load_jsonl_as_text(attack_log, "ALERT"),
            metadata={
                "source": str(attack_log),
                "type":   "Attacker-Side Injection Log",
            }
        ))

    print(f"[RAG] Loaded {len(docs)} forensic documents.")
    return docs


# ════════════════════════════════════════════════════════════════════════════════
#  OLLAMA CONNECTIVITY CHECK
# ════════════════════════════════════════════════════════════════════════════════

def _ollama_is_running() -> bool:
    try:
        r = requests.get(f"{OLLAMA_BASE_URL}/api/tags", timeout=3)
        return r.status_code == 200
    except Exception:
        return False


# ════════════════════════════════════════════════════════════════════════════════
#  LLAMAINDEX RAG ENGINE
# ════════════════════════════════════════════════════════════════════════════════

def _build_rag_engine(docs: list):
    """Build and return a LlamaIndex query engine backed by phi3:mini."""
    print("[RAG] Configuring LLM (phi3:mini via Ollama) …")
    llm   = Ollama(model=OLLAMA_MODEL, base_url=OLLAMA_BASE_URL,
                   request_timeout=120.0)
    embed = HuggingFaceEmbedding(model_name=EMBED_MODEL)

    Settings.llm             = llm
    Settings.embed_model     = embed
    Settings.node_parser     = SentenceSplitter(chunk_size=512, chunk_overlap=64)

    print("[RAG] Building vector index …")
    index  = VectorStoreIndex.from_documents(docs)
    engine = index.as_query_engine(similarity_top_k=5,
                                    response_mode="tree_summarize")
    print("[RAG] ✓ Query engine ready.\n")
    return engine


# ════════════════════════════════════════════════════════════════════════════════
#  FALLBACK: KEYWORD SEARCH  (no LLM required)
# ════════════════════════════════════════════════════════════════════════════════

def _keyword_search(query: str, docs: list) -> str:
    """
    Very basic keyword search when Ollama/LlamaIndex is unavailable.
    Returns matching lines from the forensic logs.
    """
    keywords = re.findall(r"\w+", query.lower())
    matches  = []
    for doc in docs:
        for line in doc.text.split("\n"):
            if any(kw in line.lower() for kw in keywords):
                matches.append(line)

    if not matches:
        return ("No matching entries found in forensic logs for: "
                f"{query!r}")

    summary = "\n".join(matches[:20])
    return (f"[KEYWORD SEARCH] Found {len(matches)} matching entries "
            f"(showing first 20):\n\n{summary}")


# ════════════════════════════════════════════════════════════════════════════════
#  INTERACTIVE CHAT LOOP
# ════════════════════════════════════════════════════════════════════════════════

_EXAMPLES = [
    "What anomalies occurred in the forensic log?",
    "Which CAN IDs were flagged as attacks and when?",
    "What was the airbag attack payload and at what timestamp?",
    "Summarise all CRITICAL severity events.",
    "Was there evidence of engine tampering?",
    "Which attacker IP injected commands into the CAN bus?",
]


def run_chatbot() -> None:
    print("=" * 65)
    print(" STEP 4 — Forensic RAG Chatbot")
    print(f" LLM    : {OLLAMA_MODEL} via Ollama")
    print(f" Embed  : {EMBED_MODEL}")
    print("=" * 65)

    docs = _prepare_documents()

    # ── Decide which engine to use ─────────────────────────────────────────
    use_rag = LLAMAINDEX_AVAILABLE and _ollama_is_running()

    if use_rag:
        print("[RAG] Ollama is running — using full LLM pipeline.")
        engine = _build_rag_engine(docs)
    else:
        engine = None
        reason = ("llama-index not installed"
                  if not LLAMAINDEX_AVAILABLE
                  else "Ollama not running (start with: ollama serve)")
        print(f"[RAG] ⚠  Falling back to keyword search ({reason}).")

    print("\n─── Example queries ──────────────────────────────────")
    for ex in _EXAMPLES:
        print(f"  • {ex}")
    print("──────────────────────────────────────────────────────")
    print("Type 'exit' or 'quit' to leave.\n")

    while True:
        try:
            query = input("🔍 Investigator > ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n[RAG] Session ended.")
            break

        if not query:
            continue
        if query.lower() in {"exit", "quit", "q"}:
            print("[RAG] Closing chatbot.")
            break

        print()
        ts_start = datetime.utcnow()

        if use_rag and engine:
            response = engine.query(query)
            answer   = str(response)
        else:
            answer = _keyword_search(query, docs)

        elapsed = (datetime.utcnow() - ts_start).total_seconds()

        print(f"🤖 Forensic AI:\n{answer}")
        print(f"\n   [response in {elapsed:.2f}s]\n")
        print("─" * 55)


# ════════════════════════════════════════════════════════════════════════════════
#  SINGLE-QUERY MODE  (called by the orchestrator)
# ════════════════════════════════════════════════════════════════════════════════

def query_once(question: str) -> str:
    """Non-interactive query; returns the answer as a string."""
    docs = _prepare_documents()

    if LLAMAINDEX_AVAILABLE and _ollama_is_running():
        engine = _build_rag_engine(docs)
        return str(engine.query(question))
    else:
        return _keyword_search(question, docs)


if __name__ == "__main__":
    run_chatbot()
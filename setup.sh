#!/usr/bin/env sh

set -eu

PROJECT_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
VENV_DIR="$PROJECT_ROOT/.venv"

if command -v python3 >/dev/null 2>&1; then
  PYTHON=python3
elif command -v python >/dev/null 2>&1; then
  PYTHON=python
else
  printf '%s\n' 'Python is not available on PATH.' >&2
  exit 1
fi

if [ ! -d "$VENV_DIR" ]; then
  "$PYTHON" -m venv "$VENV_DIR"
fi

case "$(uname -s 2>/dev/null || echo unknown)" in
  MINGW*|MSYS*|CYGWIN*)
    ACTIVATE_SCRIPT="$VENV_DIR/Scripts/activate"
    PIP_BIN="$VENV_DIR/Scripts/pip"
    ;;
  *)
    ACTIVATE_SCRIPT="$VENV_DIR/bin/activate"
    PIP_BIN="$VENV_DIR/bin/pip"
    ;;
esac

"$PIP_BIN" install --upgrade pip
"$PIP_BIN" install -r "$PROJECT_ROOT/requirements.txt"

printf '%s\n' "Setup complete. Activate the environment with:"
printf '  . %s\n' "$ACTIVATE_SCRIPT"
printf '%s\n' "Then run: python 6_orchestrator/full_pipeline.py --sim"
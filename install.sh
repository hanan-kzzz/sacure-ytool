#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

VENV_DIR="${SCRIPT_DIR}/.venv"

echo "============================================================"
echo "  CCTV Security Auditor - Linux Installation Script"
echo "============================================================"

# 1. Check Python 3 availability and version (>= 3.9)
if ! command -v python3 >/dev/null 2>&1; then
    echo "[ERROR] python3 is not installed or not in PATH."
    echo "Please install Python 3.9+ (e.g., sudo apt install python3 python3-venv python3-pip)."
    exit 1
fi

PYTHON_VERSION="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)'; then
    echo "[ERROR] Python 3.9+ is required. Found Python ${PYTHON_VERSION}."
    exit 1
fi
echo "[OK] Found Python ${PYTHON_VERSION}."

# Detect Termux on Android
IS_TERMUX=0
if [[ -n "${TERMUX_VERSION:-}" ]] || [[ -d "/data/data/com.termux" ]]; then
    IS_TERMUX=1
    echo "[INFO] Termux environment detected."
fi

if [[ "$IS_TERMUX" -eq 1 ]]; then
    echo "[INFO] Installing dependencies directly via pip in Termux..."
    python3 -m pip install --upgrade pip --quiet 2>/dev/null || true
    python3 -m pip install --break-system-packages -r "${SCRIPT_DIR}/requirements.txt" 2>/dev/null || python3 -m pip install -r "${SCRIPT_DIR}/requirements.txt"
else
    # Check venv module availability on standard Linux
    if ! python3 -m venv --help >/dev/null 2>&1; then
        echo "[ERROR] python3-venv module is unavailable."
        echo "Install it first (e.g., sudo apt install python3-venv)."
        exit 1
    fi

    # 2. Create virtual environment
    if [[ ! -d "${VENV_DIR}" ]]; then
        echo "[INFO] Creating virtual environment at ${VENV_DIR}..."
        python3 -m venv "${VENV_DIR}"
    else
        echo "[OK] Reusing existing virtual environment at ${VENV_DIR}."
    fi

    # shellcheck disable=SC1091
    source "${VENV_DIR}/bin/activate"

    # 3. Install dependencies
    echo "[INFO] Upgrading pip and installing dependencies..."
    python -m pip install --upgrade pip --quiet
    python -m pip install -r "${SCRIPT_DIR}/requirements.txt"
fi

# 4. Create necessary directories
echo "[INFO] Ensuring required directories exist..."
mkdir -p "${SCRIPT_DIR}/reports" "${SCRIPT_DIR}/database"

# 5. Initialize local SQLite database and verify config
echo "[INFO] Initializing SQLite audit database and verifying configuration..."
python - <<'PY'
from config import AuditorConfig, DEVICE_PROFILES
from database.database import AuditDatabase

cfg = AuditorConfig()
cfg.validate_target()
db = AuditDatabase(cfg.db_path)
print(f"[OK] Database ready at: {db.db_path}")
print(f"[OK] Loaded profiles: {', '.join(DEVICE_PROFILES.keys())}")
PY

# 6. Run basic application checks
echo "[INFO] Verifying CLI entry point..."
python "${SCRIPT_DIR}/main.py" --version
python "${SCRIPT_DIR}/main.py" --audit complete --dry-run --export none >/dev/null
echo "[OK] Dry-run sanity check passed."

# 7. Display usage instructions
echo ""
echo "============================================================"
echo "  Installation Complete!"
echo "============================================================"
echo "To activate the virtual environment and start the auditor:"
echo ""
echo "  cd \"${SCRIPT_DIR}\""
echo "  source .venv/bin/activate"
echo "  python3 main.py"
echo ""
echo "To test safely against the local simulated CCTV server:"
echo "  python3 examples/simulated_cctv_server.py --mode vulnerable &"
echo "  python3 main.py --target 127.0.0.1 --profile simulated --audit complete --confirm-authorized"
echo "============================================================"

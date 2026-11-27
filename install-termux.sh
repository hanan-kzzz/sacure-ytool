#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "============================================================"
echo "  CCTV Security Auditor - Termux (Android) Setup"
echo "============================================================"

# 1. Check or install required packages
if ! command -v python >/dev/null 2>&1; then
    echo "[INFO] Python not found. Installing Python..."
    pkg install python -y
fi

if ! command -v git >/dev/null 2>&1; then
    echo "[INFO] Git not found. Installing Git..."
    pkg install git -y
fi

PYTHON_BIN="$(command -v python3 || command -v python)"
PYTHON_VERSION="$("$PYTHON_BIN" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
echo "[OK] Found Python ${PYTHON_VERSION}."

# 2. Install dependencies (requests & rich)
echo "[INFO] Installing Python dependencies (requests, rich)..."
"$PYTHON_BIN" -m pip install --upgrade pip --quiet 2>/dev/null || true
"$PYTHON_BIN" -m pip install --break-system-packages -r requirements.txt 2>/dev/null || "$PYTHON_BIN" -m pip install -r requirements.txt

# 3. Create necessary directories
mkdir -p reports database

# 4. Verify installation
echo "[INFO] Verifying installation..."
"$PYTHON_BIN" main.py --version

echo ""
echo "============================================================"
echo "  Termux Setup Complete!"
echo "============================================================"
echo "Run the auditor:"
echo ""
echo "  python main.py <target-url>"
echo ""
echo "Example:"
echo "  python main.py https://instaprivacy-lab.netlify.app/"
echo "============================================================"

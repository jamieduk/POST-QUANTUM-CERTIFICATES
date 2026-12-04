#!/bin/bash
# (c) J~Net 2026
#
# ./setup.sh
#
# Create a local virtual environment in ./venv and install the required
# post-quantum capable cryptography build (ML-DSA / SLH-DSA).
#

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="$SCRIPT_DIR/venv"

echo "Setting up virtual environment in: $VENV_DIR"

if ! command -v python3 >/dev/null 2>&1; then
    echo "Error: python3 is not installed." >&2
    exit 1
fi

if [ ! -d "$VENV_DIR" ]; then
    python3 -m venv "$VENV_DIR"
fi

"$VENV_DIR/bin/python" -m pip install --upgrade pip
"$VENV_DIR/bin/python" -m pip install --upgrade "cryptography>=48.0.0"

echo
echo "Verifying post-quantum support..."
"$VENV_DIR/bin/python" -c "from cryptography.hazmat.primitives.asymmetric import mldsa; import cryptography; print('cryptography', cryptography.__version__, '- ML-DSA available')"

echo
echo "Setup complete. Run ./start.sh to launch the application."

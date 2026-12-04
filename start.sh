#!/bin/bash
# (c) J~Net 2026
#
# ./start.sh
#
#
#
sudo chmod +x *.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="$SCRIPT_DIR/venv"

if [ -x "$VENV_DIR/bin/python" ]; then
    exec "$VENV_DIR/bin/python" "$SCRIPT_DIR/menu.py"
fi

echo "Virtual environment not found at: $VENV_DIR"
echo "Run ./setup.sh first to install the required modules."
exit 1

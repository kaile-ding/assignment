#!/bin/bash
# setup_venv.sh — Linux/macOS virtual environment setup
# Creates Python venv and installs dependencies for test vector verification

set -e

echo "============================================"
echo " Setting up Python virtual environment"
echo "============================================"

# Check Python
if ! command -v python3 &> /dev/null; then
    echo "ERROR: Python 3 not found. Please install Python 3.9+ first."
    exit 1
fi

# Create venv
if [ ! -d "venv" ]; then
    echo "Creating virtual environment..."
    python3 -m venv venv
else
    echo "Virtual environment already exists."
fi

# Activate and install
echo "Installing dependencies..."
source venv/bin/activate
pip install --upgrade pip
pip install pycryptodome

echo ""
echo "============================================"
echo " Virtual environment setup complete!"
echo ""
echo " To activate: source venv/bin/activate"
echo "============================================"

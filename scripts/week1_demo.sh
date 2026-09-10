#!/usr/bin/env bash
set -e

echo "=== Stateful Firewall Engine: Week 1 Demo ==="
echo ""
echo "[1/3] Running automated tests..."
python -m pytest

echo ""
echo "[2/3] Creating demonstration PCAP..."
PYTHONPATH=src python scripts/create_demo_pcap.py

echo ""
echo "[3/3] Replaying PCAP through firewall engine..."
PYTHONPATH=src python main.py --pcap captures/demo-traffic.pcap --log logs/week1-demo-events.jsonl

echo ""
echo "=== Demo Complete ==="
echo "Security events written to logs/week1-demo-events.jsonl"

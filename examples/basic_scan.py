#!/usr/bin/env python3
"""
Example: Basic IoT network scan

This script demonstrates how to perform a basic scan of a network
to discover IoT devices.
"""

import sys
import os

# Add parent directory to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.scanner import NetworkScanner
from src.database import Database
import json


def main():
    """Run a basic network scan."""
    
    # Target network
    target = "192.168.1.0/24"
    
    print(f"🔍 Scanning network: {target}")
    print("-" * 60)
    
    # Initialize scanner
    scanner = NetworkScanner()
    
    # Perform quick scan
    results = scanner.quick_scan(target)
    
    # Display results
    devices = results.get("devices", [])
    print(f"\n✓ Found {len(devices)} devices\n")
    
    for device in devices:
        print(f"📱 Device: {device['ip']}")
        print(f"   Hostname: {device.get('hostname', 'Unknown')}")
        print(f"   Type: {device.get('device_type', 'Unknown')}")
        print(f"   Open Ports: {len(device.get('open_ports', []))}")
        print()
    
    # Save to database
    db = Database("sqlite:///data/iot_scanner.db")
    for device in devices:
        db.add_device(device)
    
    print(f"💾 Saved {len(devices)} devices to database")
    
    # Export to JSON
    with open("scan_results.json", "w") as f:
        json.dump(results, f, indent=2)
    
    print("📄 Results exported to scan_results.json")


if __name__ == "__main__":
    main()

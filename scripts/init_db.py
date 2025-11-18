#!/usr/bin/env python3
"""Initialize the IoT Security Scanner database."""

import os
import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../src')))

from dotenv import load_dotenv
from database import Database
from loguru import logger


def main():
    """Initialize the database with schema."""
    # Load environment variables
    load_dotenv()

    # Get database URL
    db_url = os.getenv("DATABASE_URL", "sqlite:///data/iot_scanner.db")

    print("=" * 60)
    print("IoT Security Scanner - Database Initialization")
    print("=" * 60)
    print(f"\nDatabase URL: {db_url}")

    # Create data directory if using SQLite
    if db_url.startswith("sqlite"):
        db_path = db_url.replace("sqlite:///", "")
        data_dir = os.path.dirname(db_path)
        if data_dir:
            os.makedirs(data_dir, exist_ok=True)
            print(f"Data directory: {data_dir}")

    print("\nInitializing database schema...")

    try:
        # Initialize database
        db = Database(db_url)
        db.init_db()

        print("\n✓ Database initialized successfully!")
        print("\nTables created:")
        print("  - devices")
        print("  - vulnerabilities")
        print("  - scans")
        print("  - scan_results")

        # Test the connection
        print("\nTesting database connection...")
        devices = db.get_all_devices()
        print(f"✓ Connection successful! Found {len(devices)} existing devices")

        print("\n" + "=" * 60)
        print("Database is ready to use!")
        print("=" * 60)
        print("\nYou can now run:")
        print("  python src/cli.py scan <target>")
        print("  python src/cli.py report")
        print()

        return 0

    except Exception as e:
        print(f"\n✗ Error initializing database: {e}")
        logger.exception("Database initialization failed")
        return 1


if __name__ == "__main__":
    sys.exit(main())

"""Database interface for IoT scanner."""

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session
from typing import List, Optional, Dict
from loguru import logger
from datetime import datetime

from .models import Base, Device, Vulnerability, Scan, ScanResult


class Database:
    """Database interface for IoT scanner operations."""

    def __init__(self, database_url: str):
        """
        Initialize database connection.

        Args:
            database_url: SQLAlchemy database URL
        """
        self.engine = create_engine(database_url)
        self.SessionLocal = sessionmaker(bind=self.engine)
        Base.metadata.create_all(self.engine)
        logger.info(f"Database initialized: {database_url}")

    def get_session(self) -> Session:
        """Get a new database session."""
        return self.SessionLocal()

    def add_device(self, device_info: Dict) -> Device:
        """Add or update a device in the database."""
        session = self.get_session()
        try:
            device = session.query(Device).filter_by(
                ip_address=device_info["ip"]
            ).first()

            if device:
                device.last_seen = datetime.utcnow()
                device.hostname = device_info.get("hostname")
                device.device_type = device_info.get("device_type")
                device.os_info = device_info.get("os_info")
                device.open_ports = device_info.get("open_ports")
                device.shodan_data = device_info.get("shodan_data")
            else:
                device = Device(
                    ip_address=device_info["ip"],
                    hostname=device_info.get("hostname"),
                    device_type=device_info.get("device_type"),
                    os_info=device_info.get("os_info"),
                    open_ports=device_info.get("open_ports"),
                    shodan_data=device_info.get("shodan_data"),
                )
                session.add(device)

            session.commit()
            session.refresh(device)
            return device
        finally:
            session.close()

    def add_vulnerability(self, vuln_info: Dict) -> Vulnerability:
        """Add or update a vulnerability in the database."""
        session = self.get_session()
        try:
            vuln = session.query(Vulnerability).filter_by(
                cve_id=vuln_info["cve"]
            ).first()

            if not vuln:
                vuln = Vulnerability(
                    cve_id=vuln_info["cve"],
                    description=vuln_info.get("description"),
                    cvss_score=vuln_info.get("cvss"),
                    severity=vuln_info.get("severity"),
                    references=vuln_info.get("references"),
                )
                session.add(vuln)
                session.commit()
                session.refresh(vuln)

            return vuln
        finally:
            session.close()

    def create_scan(self, target: str, scan_type: str = "network") -> Scan:
        """Create a new scan session."""
        session = self.get_session()
        try:
            scan = Scan(target=target, scan_type=scan_type)
            session.add(scan)
            session.commit()
            session.refresh(scan)
            return scan
        finally:
            session.close()

    def get_all_devices(self) -> List[Device]:
        """Get all devices from database."""
        session = self.get_session()
        try:
            return session.query(Device).all()
        finally:
            session.close()

    def get_device_vulnerabilities(self, device_id: int) -> List[Vulnerability]:
        """Get all vulnerabilities for a specific device."""
        session = self.get_session()
        try:
            results = session.query(ScanResult).filter_by(
                device_id=device_id
            ).all()
            return [r.vulnerability for r in results if r.vulnerability]
        finally:
            session.close()

    def delete_device(self, device_id: int) -> bool:
        """
        Delete a device and its associated scan results.

        Args:
            device_id: ID of the device to delete

        Returns:
            True if deleted, False if not found
        """
        session = self.get_session()
        try:
            device = session.query(Device).filter_by(id=device_id).first()
            if device:
                # Delete associated scan results first
                session.query(ScanResult).filter_by(device_id=device_id).delete()
                session.delete(device)
                session.commit()
                logger.info(f"Deleted device {device.ip_address} (ID: {device_id})")
                return True
            return False
        except Exception as e:
            session.rollback()
            logger.error(f"Error deleting device {device_id}: {str(e)}")
            raise
        finally:
            session.close()

    def init_db(self) -> None:
        """Initialize database schema (create all tables)."""
        try:
            Base.metadata.create_all(self.engine)
            logger.info("Database schema initialized successfully")
        except Exception as e:
            logger.error(f"Failed to initialize database schema: {str(e)}")
            raise

    def get_device_by_ip(self, ip_address: str) -> Optional[Device]:
        """
        Get a device by its IP address.

        Args:
            ip_address: IP address to search for

        Returns:
            Device if found, None otherwise
        """
        session = self.get_session()
        try:
            return session.query(Device).filter_by(ip_address=ip_address).first()
        finally:
            session.close()

    def get_scans(self, limit: int = 10) -> List[Scan]:
        """
        Get recent scans.

        Args:
            limit: Maximum number of scans to return

        Returns:
            List of recent scans
        """
        session = self.get_session()
        try:
            return session.query(Scan).order_by(Scan.start_time.desc()).limit(limit).all()
        finally:
            session.close()

    def update_scan_status(self, scan_id: int, status: str, end_time: Optional[datetime] = None) -> None:
        """
        Update scan status and optionally set end time.

        Args:
            scan_id: ID of the scan to update
            status: New status (running, completed, failed)
            end_time: Optional end time
        """
        session = self.get_session()
        try:
            scan = session.query(Scan).filter_by(id=scan_id).first()
            if scan:
                scan.status = status
                if end_time:
                    scan.end_time = end_time
                session.commit()
                logger.info(f"Updated scan {scan_id} status to {status}")
        except Exception as e:
            session.rollback()
            logger.error(f"Error updating scan status: {str(e)}")
            raise
        finally:
            session.close()

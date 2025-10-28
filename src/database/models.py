"""SQLAlchemy models for IoT scanner database."""

from sqlalchemy import Column, Integer, String, DateTime, ForeignKey, JSON, Float, Text
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import relationship
from datetime import datetime

Base = declarative_base()


class Device(Base):
    """IoT device model."""

    __tablename__ = "devices"

    id = Column(Integer, primary_key=True)
    ip_address = Column(String(45), unique=True, nullable=False, index=True)
    hostname = Column(String(255))
    device_type = Column(String(100))
    vendor = Column(String(100))
    os_info = Column(JSON)
    open_ports = Column(JSON)
    last_seen = Column(DateTime, default=datetime.utcnow)
    first_discovered = Column(DateTime, default=datetime.utcnow)
    shodan_data = Column(JSON)
    
    scan_results = relationship("ScanResult", back_populates="device")


class Vulnerability(Base):
    """Vulnerability model."""

    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True)
    cve_id = Column(String(20), unique=True, nullable=False, index=True)
    description = Column(Text)
    cvss_score = Column(Float)
    severity = Column(String(20))
    published_date = Column(DateTime)
    references = Column(JSON)
    affected_products = Column(JSON)
    
    scan_results = relationship("ScanResult", back_populates="vulnerability")


class Scan(Base):
    """Scan session model."""

    __tablename__ = "scans"

    id = Column(Integer, primary_key=True)
    start_time = Column(DateTime, default=datetime.utcnow)
    end_time = Column(DateTime)
    target = Column(String(100), nullable=False)
    scan_type = Column(String(50))
    status = Column(String(20), default="running")
    devices_found = Column(Integer, default=0)
    vulnerabilities_found = Column(Integer, default=0)
    
    scan_results = relationship("ScanResult", back_populates="scan")


class ScanResult(Base):
    """Scan result linking devices to vulnerabilities."""

    __tablename__ = "scan_results"

    id = Column(Integer, primary_key=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False)
    device_id = Column(Integer, ForeignKey("devices.id"), nullable=False)
    vulnerability_id = Column(Integer, ForeignKey("vulnerabilities.id"))
    risk_level = Column(String(20))
    detected_at = Column(DateTime, default=datetime.utcnow)
    remediation_status = Column(String(50), default="open")
    notes = Column(Text)
    
    scan = relationship("Scan", back_populates="scan_results")
    device = relationship("Device", back_populates="scan_results")
    vulnerability = relationship("Vulnerability", back_populates="scan_results")

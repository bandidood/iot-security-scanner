"""Pytest configuration and fixtures for IoT Security Scanner tests."""

import pytest
import tempfile
import os
from pathlib import Path

# Add src to path
import sys
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../src')))


@pytest.fixture
def temp_db():
    """Create a temporary database for testing."""
    with tempfile.NamedTemporaryFile(delete=False, suffix='.db') as f:
        db_path = f.name

    db_url = f"sqlite:///{db_path}"
    yield db_url

    # Cleanup
    try:
        os.unlink(db_path)
    except:
        pass


@pytest.fixture
def sample_device():
    """Sample device data for testing."""
    return {
        "ip": "192.168.1.100",
        "hostname": "test-camera",
        "device_type": "camera",
        "state": "up",
        "protocols": ["tcp"],
        "open_ports": [
            {
                "port": 80,
                "protocol": "tcp",
                "service": "http",
                "product": "IP Camera Web Server",
                "version": "1.0",
                "extrainfo": "",
            },
            {
                "port": 554,
                "protocol": "tcp",
                "service": "rtsp",
                "product": "RTSP Server",
                "version": "",
                "extrainfo": "",
            },
        ],
        "os_info": {
            "name": "Linux 2.6.X",
            "accuracy": 95,
            "type": "general purpose",
        },
    }


@pytest.fixture
def sample_devices():
    """Sample list of devices for testing."""
    return [
        {
            "ip": "192.168.1.100",
            "hostname": "camera-1",
            "device_type": "camera",
            "open_ports": [
                {"port": 80, "protocol": "tcp", "service": "http"},
                {"port": 554, "protocol": "tcp", "service": "rtsp"},
            ],
            "os_info": {},
            "shodan_data": {},
        },
        {
            "ip": "192.168.1.101",
            "hostname": "router-1",
            "device_type": "router",
            "open_ports": [
                {"port": 23, "protocol": "tcp", "service": "telnet"},
                {"port": 80, "protocol": "tcp", "service": "http"},
            ],
            "os_info": {},
            "shodan_data": {
                "vulnerabilities": ["CVE-2023-1234"],
            },
        },
        {
            "ip": "192.168.1.102",
            "hostname": "smart-plug-1",
            "device_type": "smart_plug",
            "open_ports": [
                {"port": 443, "protocol": "tcp", "service": "https"},
            ],
            "os_info": {},
            "shodan_data": {},
        },
    ]


@pytest.fixture
def sample_vulnerability():
    """Sample vulnerability data for testing."""
    return {
        "cve": "CVE-2023-1234",
        "description": "Critical buffer overflow vulnerability",
        "cvss": 9.8,
        "severity": "CRITICAL",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2023-1234",
        ],
    }


@pytest.fixture
def sample_assessment():
    """Sample security assessment for testing."""
    return {
        "device_ip": "192.168.1.100",
        "risk_level": "HIGH",
        "risk_score": 75,
        "findings": [
            {
                "category": "insecure_protocol",
                "severity": "HIGH",
                "description": "Telnet service detected",
                "port": 23,
            },
        ],
        "recommendations": [
            {
                "priority": "HIGH",
                "title": "Disable Telnet",
                "description": "Replace telnet with SSH",
            },
        ],
    }


@pytest.fixture
def mock_nmap_result():
    """Mock Nmap scan result."""
    return {
        "nmap": {
            "scanstats": {
                "uphosts": "3",
                "downhosts": "0",
                "totalhosts": "3",
            },
        },
        "scan": {
            "192.168.1.100": {
                "hostnames": [{"name": "camera-1", "type": "PTR"}],
                "addresses": {"ipv4": "192.168.1.100"},
                "status": {"state": "up"},
                "tcp": {
                    80: {
                        "state": "open",
                        "name": "http",
                        "product": "nginx",
                        "version": "1.18.0",
                    },
                },
            },
        },
    }


@pytest.fixture
def temp_report_dir():
    """Create a temporary directory for report output."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield tmpdir


@pytest.fixture(autouse=True)
def setup_logging():
    """Setup logging for tests."""
    from loguru import logger
    logger.remove()  # Remove default handler
    logger.add(
        lambda msg: None,  # Suppress output during tests
        level="ERROR"
    )

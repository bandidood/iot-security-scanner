"""Tests for network scanner module."""

import pytest
from unittest.mock import Mock, patch
from src.scanner.network_scanner import NetworkScanner
from src.scanner.device_fingerprint import DeviceFingerprint


class TestNetworkScanner:
    """Test NetworkScanner class."""

    def test_scanner_initialization(self):
        """Test scanner initializes correctly."""
        scanner = NetworkScanner()
        assert scanner is not None
        assert scanner.timeout == 300

    def test_validate_target_valid_network(self):
        """Test target validation with valid network."""
        scanner = NetworkScanner()
        # Should not raise exception
        scanner._validate_target("192.168.1.0/24")

    def test_validate_target_invalid(self):
        """Test target validation with invalid target."""
        scanner = NetworkScanner()
        with pytest.raises(ValueError):
            scanner._validate_target("invalid!!target")

    @patch('nmap.PortScanner')
    def test_identify_iot_device_camera(self, mock_scanner):
        """Test IoT device identification for camera."""
        scanner = NetworkScanner()
        device_info = {
            "ip": "192.168.1.100",
            "open_ports": [
                {"port": 554, "service": "rtsp", "product": "Camera RTSP"}
            ],
            "os_info": {}
        }
        
        device_type = scanner._identify_iot_device(device_info)
        assert device_type == "IP Camera"


class TestDeviceFingerprint:
    """Test DeviceFingerprint class."""

    def test_fingerprint_initialization(self):
        """Test fingerprinter initializes correctly."""
        fp = DeviceFingerprint()
        assert fp is not None

    def test_classify_camera_device(self):
        """Test classification of camera device."""
        fp = DeviceFingerprint()
        device_info = {
            "ip": "192.168.1.100",
            "hostname": "camera-lobby",
            "open_ports": [
                {"port": 554, "service": "rtsp", "product": "Hikvision Camera"}
            ],
            "os_info": {}
        }
        
        result = fp.classify_device(device_info)
        assert result["primary_type"] == "camera"
        assert result["confidence"] > 0

    def test_extract_vendor_hikvision(self):
        """Test vendor extraction for Hikvision."""
        fp = DeviceFingerprint()
        device_info = {
            "ip": "192.168.1.100",
            "hostname": "hikvision-cam",
            "open_ports": [
                {"port": 80, "service": "http", "product": "Hikvision", "extrainfo": ""}
            ],
            "os_info": {}
        }
        
        vendor = fp.extract_vendor_info(device_info)
        assert vendor is not None
        assert vendor["name"] == "Hikvision"

    def test_identify_security_risks_telnet(self):
        """Test security risk identification for Telnet."""
        fp = DeviceFingerprint()
        device_info = {
            "ip": "192.168.1.100",
            "open_ports": [
                {"port": 23, "service": "telnet", "product": "", "extrainfo": ""}
            ]
        }
        
        risks = fp.identify_security_risks(device_info)
        assert len(risks) > 0
        assert any(r["type"] == "insecure_protocol" for r in risks)
        assert any(r["severity"] == "high" for r in risks)

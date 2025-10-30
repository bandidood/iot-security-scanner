"""Tests for the security assessment module."""

import pytest
from src.assessment.security_assessor import SecurityAssessor


@pytest.mark.unit
class TestSecurityAssessor:
    """Test cases for SecurityAssessor class."""

    @pytest.fixture
    def assessor(self):
        """Create a SecurityAssessor instance."""
        return SecurityAssessor()

    @pytest.fixture
    def sample_device(self):
        """Sample device data for testing."""
        return {
            "ip": "192.168.1.100",
            "hostname": "iot-camera-01",
            "device_type": "IP Camera",
            "open_ports": [
                {"port": 80, "protocol": "tcp", "service": "http", "product": "nginx"},
                {"port": 554, "protocol": "tcp", "service": "rtsp", "product": ""},
            ],
            "os_info": {"name": "Linux 3.x", "accuracy": 95},
            "shodan_data": {},
        }

    @pytest.fixture
    def vulnerable_device(self):
        """Device with known vulnerabilities."""
        return {
            "ip": "192.168.1.101",
            "hostname": "vulnerable-router",
            "device_type": "Router",
            "open_ports": [
                {"port": 23, "protocol": "tcp", "service": "telnet", "product": ""},
                {"port": 21, "protocol": "tcp", "service": "ftp", "product": ""},
                {"port": 80, "protocol": "tcp", "service": "http", "product": ""},
            ],
            "os_info": {},
            "shodan_data": {
                "vulns": [
                    {
                        "cve_id": "CVE-2023-1234",
                        "description": "Critical buffer overflow",
                        "cvss": 9.8,
                    },
                    {
                        "cve_id": "CVE-2023-5678",
                        "description": "Authentication bypass",
                        "cvss": 7.5,
                    },
                ]
            },
        }

    def test_assess_device_basic(self, assessor, sample_device):
        """Test basic device assessment."""
        assessment = assessor.assess_device(sample_device)

        assert assessment is not None
        assert assessment["device_ip"] == "192.168.1.100"
        assert assessment["device_type"] == "IP Camera"
        assert "risk_score" in assessment
        assert "risk_level" in assessment
        assert "findings" in assessment
        assert "recommendations" in assessment

    def test_assess_low_risk_device(self, assessor, sample_device):
        """Test assessment of a low-risk device."""
        # Modify device to have only secure ports
        sample_device["open_ports"] = [
            {"port": 443, "protocol": "tcp", "service": "https", "product": "nginx"},
            {"port": 22, "protocol": "tcp", "service": "ssh", "product": "openssh"},
        ]

        assessment = assessor.assess_device(sample_device)

        assert assessment["risk_level"] in ["LOW", "MEDIUM"]
        assert assessment["risk_score"] < 50

    def test_assess_high_risk_ports(self, assessor, vulnerable_device):
        """Test detection of high-risk ports."""
        assessment = assessor.assess_device(vulnerable_device)

        # Should detect telnet and FTP
        high_risk_findings = [
            f for f in assessment["findings"]
            if f["severity"] == "HIGH" and f["category"] == "Insecure Protocol"
        ]

        assert len(high_risk_findings) >= 2
        assert assessment["risk_score"] >= 60  # Telnet (30) + FTP (30)

    def test_assess_vulnerabilities(self, assessor, vulnerable_device):
        """Test vulnerability assessment from Shodan data."""
        assessment = assessor.assess_device(vulnerable_device)

        vuln_findings = [
            f for f in assessment["findings"]
            if f["category"] == "Known Vulnerability"
        ]

        assert len(vuln_findings) == 2

        # Check for critical vulnerability
        critical_vulns = [f for f in vuln_findings if f["severity"] == "CRITICAL"]
        assert len(critical_vulns) == 1
        assert critical_vulns[0]["cvss_score"] == 9.8

    def test_calculate_risk_level(self, assessor):
        """Test risk level calculation."""
        test_cases = [
            (0, "LOW"),
            (20, "LOW"),
            (30, "MEDIUM"),
            (55, "HIGH"),
            (85, "CRITICAL"),
        ]

        for score, expected_level in test_cases:
            assessment = {"risk_score": score}
            assessor._calculate_risk_level(assessment)
            assert assessment["risk_level"] == expected_level

    def test_protocol_assessment(self, assessor):
        """Test IoT protocol security assessment."""
        device = {
            "ip": "192.168.1.102",
            "device_type": "MQTT Broker",
            "open_ports": [
                {"port": 1883, "protocol": "tcp", "service": "mqtt", "product": ""}
            ],
            "shodan_data": {},
        }

        assessment = assessor.assess_device(device)

        # Should find unencrypted MQTT without secure alternative
        unencrypted_findings = [
            f for f in assessment["findings"]
            if f["category"] == "Unencrypted Protocol"
        ]

        assert len(unencrypted_findings) >= 1

    def test_excessive_open_ports(self, assessor):
        """Test detection of excessive open ports."""
        device = {
            "ip": "192.168.1.103",
            "device_type": "Unknown",
            "open_ports": [
                {"port": i, "protocol": "tcp", "service": f"service{i}", "product": ""}
                for i in range(1, 15)
            ],
            "shodan_data": {},
        }

        assessment = assessor.assess_device(device)

        # Should flag excessive ports
        config_findings = [
            f for f in assessment["findings"]
            if f["category"] == "Configuration"
        ]

        assert len(config_findings) >= 1
        assert assessment["risk_score"] >= 10

    def test_recommendations_generation(self, assessor, vulnerable_device):
        """Test recommendation generation."""
        assessment = assessor.assess_device(vulnerable_device)

        assert len(assessment["recommendations"]) > 0

        # Should include recommendation to disable insecure protocols
        action_names = [r["action"] for r in assessment["recommendations"]]
        assert "Disable Insecure Protocols" in action_names

        # Should have priority levels
        priorities = {r["priority"] for r in assessment["recommendations"]}
        assert priorities.intersection({"CRITICAL", "HIGH", "MEDIUM"})

    def test_summary_report_generation(self, assessor, sample_device, vulnerable_device):
        """Test summary report from multiple assessments."""
        assessments = [
            assessor.assess_device(sample_device),
            assessor.assess_device(vulnerable_device),
        ]

        summary = assessor.generate_summary_report(assessments)

        assert summary["total_devices"] == 2
        assert "risk_distribution" in summary
        assert "common_issues" in summary
        assert "compliance_summary" in summary

        # Check risk distribution
        assert sum(summary["risk_distribution"].values()) == 2

    def test_outdated_software_detection(self, assessor):
        """Test detection of outdated software."""
        device = {
            "ip": "192.168.1.104",
            "device_type": "Router",
            "open_ports": [
                {
                    "port": 80,
                    "protocol": "tcp",
                    "service": "http",
                    "product": "old router firmware",
                    "version": "legacy 1.0",
                }
            ],
            "shodan_data": {},
        }

        assessment = assessor.assess_device(device)

        outdated_findings = [
            f for f in assessment["findings"]
            if f["category"] == "Outdated Software"
        ]

        assert len(outdated_findings) >= 1

    def test_default_configuration_detection(self, assessor):
        """Test detection of default configuration."""
        device = {
            "ip": "192.168.1.105",
            "hostname": "localhost",  # Generic hostname
            "device_type": "IP Camera",
            "open_ports": [
                {"port": 80, "protocol": "tcp", "service": "http", "product": ""}
            ],
            "shodan_data": {},
        }

        assessment = assessor.assess_device(device)

        assert len(assessment["compliance_issues"]) > 0

    def test_empty_device(self, assessor):
        """Test assessment of device with minimal data."""
        device = {
            "ip": "192.168.1.106",
            "open_ports": [],
            "shodan_data": {},
        }

        assessment = assessor.assess_device(device)

        assert assessment is not None
        assert assessment["risk_level"] == "LOW"
        assert len(assessment["findings"]) == 0


@pytest.mark.unit
class TestSecurityAssessorEdgeCases:
    """Test edge cases and error handling."""

    @pytest.fixture
    def assessor(self):
        """Create a SecurityAssessor instance."""
        return SecurityAssessor()

    def test_missing_optional_fields(self, assessor):
        """Test handling of missing optional fields."""
        minimal_device = {
            "ip": "192.168.1.200",
            "open_ports": [],
        }

        assessment = assessor.assess_device(minimal_device)

        assert assessment is not None
        assert assessment["device_ip"] == "192.168.1.200"

    def test_malformed_vulnerability_data(self, assessor):
        """Test handling of malformed vulnerability data."""
        device = {
            "ip": "192.168.1.201",
            "open_ports": [],
            "shodan_data": {
                "vulns": [
                    {"description": "Missing CVE ID"},  # No cve_id
                    {"cve_id": "CVE-2023-9999"},  # Missing cvss
                ]
            },
        }

        # Should not raise an exception
        assessment = assessor.assess_device(device)
        assert assessment is not None

    def test_unknown_port_numbers(self, assessor):
        """Test handling of uncommon port numbers."""
        device = {
            "ip": "192.168.1.202",
            "open_ports": [
                {"port": 12345, "protocol": "tcp", "service": "unknown", "product": ""}
            ],
            "shodan_data": {},
        }

        assessment = assessor.assess_device(device)

        # Should complete without errors
        assert assessment is not None
        assert assessment["risk_score"] >= 0

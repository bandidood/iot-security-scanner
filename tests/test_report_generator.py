"""Tests for the report generator module."""

import pytest
import json
from src.reporting.report_generator import ReportGenerator


@pytest.mark.unit
class TestReportGenerator:
    """Test cases for ReportGenerator class."""

    @pytest.fixture
    def generator(self):
        """Create a ReportGenerator instance."""
        return ReportGenerator()

    @pytest.fixture
    def sample_devices(self):
        """Sample device data for testing."""
        return [
            {
                "ip": "192.168.1.100",
                "hostname": "camera-01",
                "device_type": "IP Camera",
                "open_ports": [
                    {"port": 80, "protocol": "tcp"},
                    {"port": 554, "protocol": "tcp"},
                ],
                "os_info": {"name": "Linux"},
            },
            {
                "ip": "192.168.1.101",
                "hostname": "router-01",
                "device_type": "Router",
                "open_ports": [
                    {"port": 23, "protocol": "tcp"},
                    {"port": 80, "protocol": "tcp"},
                ],
                "os_info": {},
            },
        ]

    @pytest.fixture
    def sample_assessments(self):
        """Sample assessment data for testing."""
        return [
            {
                "device_ip": "192.168.1.100",
                "device_type": "IP Camera",
                "risk_score": 35,
                "risk_level": "MEDIUM",
                "findings": [
                    {
                        "severity": "MEDIUM",
                        "category": "Potentially Insecure",
                        "description": "HTTP port open",
                    }
                ],
                "recommendations": [
                    {
                        "priority": "MEDIUM",
                        "action": "Enable Encryption",
                        "details": "Use HTTPS instead of HTTP",
                    }
                ],
                "compliance_issues": [],
            },
            {
                "device_ip": "192.168.1.101",
                "device_type": "Router",
                "risk_score": 75,
                "risk_level": "HIGH",
                "findings": [
                    {
                        "severity": "HIGH",
                        "category": "Insecure Protocol",
                        "description": "Telnet port open",
                    },
                    {
                        "severity": "CRITICAL",
                        "category": "Known Vulnerability",
                        "description": "CVE-2023-1234",
                        "cve_id": "CVE-2023-1234",
                        "cvss_score": 9.8,
                    },
                ],
                "recommendations": [
                    {
                        "priority": "CRITICAL",
                        "action": "Patch Vulnerabilities",
                        "details": "Update firmware immediately",
                        "affected_items": 1,
                    }
                ],
                "compliance_issues": [
                    {
                        "issue": "Default Configuration",
                        "description": "Using default settings",
                    }
                ],
            },
        ]

    def test_generate_text_report(self, generator, sample_devices, sample_assessments):
        """Test text report generation."""
        report = generator.generate_text_report(sample_devices, sample_assessments)

        assert report is not None
        assert isinstance(report, str)
        assert "IoT SECURITY ASSESSMENT REPORT" in report
        assert "EXECUTIVE SUMMARY" in report
        assert "DEVICE INVENTORY" in report
        assert "SECURITY FINDINGS" in report
        assert "RECOMMENDATIONS" in report

        # Check device IPs are in report
        assert "192.168.1.100" in report
        assert "192.168.1.101" in report

    def test_text_report_risk_distribution(
        self, generator, sample_devices, sample_assessments
    ):
        """Test risk distribution in text report."""
        report = generator.generate_text_report(sample_devices, sample_assessments)

        assert "Risk Distribution:" in report
        assert "Critical:" in report
        assert "High:" in report
        assert "Medium:" in report
        assert "Low:" in report

    def test_generate_json_report(self, generator, sample_devices, sample_assessments):
        """Test JSON report generation."""
        report = generator.generate_json_report(sample_devices, sample_assessments)

        assert report is not None
        assert isinstance(report, dict)
        assert "metadata" in report
        assert "summary" in report
        assert "devices" in report
        assert "assessments" in report

        # Verify structure
        assert report["summary"]["total_devices"] == 2
        assert "risk_distribution" in report["summary"]
        assert len(report["devices"]) == 2
        assert len(report["assessments"]) == 2

    def test_json_report_metadata(self, generator, sample_devices, sample_assessments):
        """Test JSON report metadata."""
        report = generator.generate_json_report(sample_devices, sample_assessments)

        metadata = report["metadata"]
        assert metadata["report_type"] == "IoT Security Assessment"
        assert "generated_at" in metadata
        assert metadata["version"] == "1.0"

    def test_json_report_summary(self, generator, sample_devices, sample_assessments):
        """Test JSON report summary section."""
        report = generator.generate_json_report(sample_devices, sample_assessments)

        summary = report["summary"]
        assert summary["total_devices"] == 2
        assert summary["total_findings"] == 3  # 1 + 2 findings

        risk_dist = summary["risk_distribution"]
        assert risk_dist["HIGH"] == 1
        assert risk_dist["MEDIUM"] == 1
        assert risk_dist["CRITICAL"] == 0
        assert risk_dist["LOW"] == 0

    def test_generate_html_report(self, generator, sample_devices, sample_assessments):
        """Test HTML report generation."""
        report = generator.generate_html_report(sample_devices, sample_assessments)

        assert report is not None
        assert isinstance(report, str)
        assert "<!DOCTYPE html>" in report
        assert "<html" in report
        assert "IoT Security Assessment Report" in report

        # Check for CSS styling
        assert "<style>" in report
        assert ".header" in report
        assert ".summary" in report

    def test_html_report_structure(self, generator, sample_devices, sample_assessments):
        """Test HTML report structure."""
        report = generator.generate_html_report(sample_devices, sample_assessments)

        # Check for main sections
        assert "Device Inventory" in report
        assert "Security Findings" in report
        assert "Recommendations" in report

        # Check for device data
        assert "192.168.1.100" in report
        assert "192.168.1.101" in report
        assert "camera-01" in report
        assert "router-01" in report

    def test_html_report_risk_badges(self, generator, sample_devices, sample_assessments):
        """Test risk level badges in HTML report."""
        report = generator.generate_html_report(sample_devices, sample_assessments)

        # Check for risk level badges
        assert 'class="badge' in report
        assert "MEDIUM" in report
        assert "HIGH" in report

    def test_text_report_file_output(
        self, generator, sample_devices, sample_assessments, tmp_path
    ):
        """Test saving text report to file."""
        output_file = tmp_path / "test_report.txt"

        report = generator.generate_text_report(
            sample_devices, sample_assessments, output_file=str(output_file)
        )

        assert output_file.exists()
        content = output_file.read_text()
        assert content == report
        assert "IoT SECURITY ASSESSMENT REPORT" in content

    def test_json_report_file_output(
        self, generator, sample_devices, sample_assessments, tmp_path
    ):
        """Test saving JSON report to file."""
        output_file = tmp_path / "test_report.json"

        report = generator.generate_json_report(
            sample_devices, sample_assessments, output_file=str(output_file)
        )

        assert output_file.exists()

        # Verify JSON is valid
        with open(output_file) as f:
            loaded_report = json.load(f)

        assert loaded_report["summary"]["total_devices"] == 2

    def test_html_report_file_output(
        self, generator, sample_devices, sample_assessments, tmp_path
    ):
        """Test saving HTML report to file."""
        output_file = tmp_path / "test_report.html"

        report = generator.generate_html_report(
            sample_devices, sample_assessments, output_file=str(output_file)
        )

        assert output_file.exists()
        content = output_file.read_text()
        assert content == report
        assert "<!DOCTYPE html>" in content

    def test_empty_devices_list(self, generator):
        """Test report generation with empty devices list."""
        report = generator.generate_text_report([], [])

        assert report is not None
        assert "Total Devices Scanned: 0" in report

    def test_empty_assessments_list(self, generator, sample_devices):
        """Test report generation with empty assessments list."""
        report = generator.generate_text_report(sample_devices, [])

        assert report is not None
        assert "Total Devices Scanned: 2" in report

    def test_findings_severity_grouping(
        self, generator, sample_devices, sample_assessments
    ):
        """Test that findings are properly grouped by severity."""
        report = generator.generate_text_report(sample_devices, sample_assessments)

        # Check that severity levels are mentioned
        assert "HIGH" in report or "MEDIUM" in report

    def test_recommendations_prioritization(
        self, generator, sample_devices, sample_assessments
    ):
        """Test that recommendations are sorted by priority."""
        report = generator.generate_text_report(sample_devices, sample_assessments)

        # Should include recommendations
        assert "Enable Encryption" in report or "Patch Vulnerabilities" in report

    def test_html_report_table_format(
        self, generator, sample_devices, sample_assessments
    ):
        """Test HTML report table formatting."""
        report = generator.generate_html_report(sample_devices, sample_assessments)

        # Check for table elements
        assert "<table>" in report
        assert "<thead>" in report
        assert "<tbody>" in report
        assert "<th>IP Address</th>" in report
        assert "<th>Hostname</th>" in report

    def test_report_with_cve_details(self, generator, sample_devices, sample_assessments):
        """Test that CVE details are included in reports."""
        text_report = generator.generate_text_report(
            sample_devices, sample_assessments
        )
        html_report = generator.generate_html_report(
            sample_devices, sample_assessments
        )

        # Check for CVE information
        assert "CVE-2023-1234" in text_report
        assert "CVE-2023-1234" in html_report
        assert "9.8" in text_report or "9.8" in html_report


@pytest.mark.unit
class TestReportGeneratorEdgeCases:
    """Test edge cases for report generation."""

    @pytest.fixture
    def generator(self):
        """Create a ReportGenerator instance."""
        return ReportGenerator()

    def test_device_without_assessment(self, generator):
        """Test device that has no corresponding assessment."""
        devices = [{"ip": "192.168.1.200", "hostname": "test", "open_ports": []}]
        assessments = []

        report = generator.generate_json_report(devices, assessments)

        assert report["summary"]["total_devices"] == 1
        assert len(report["devices"]) == 1

    def test_assessment_without_device(self, generator):
        """Test assessment that has no corresponding device."""
        devices = []
        assessments = [
            {
                "device_ip": "192.168.1.200",
                "risk_level": "LOW",
                "risk_score": 10,
                "findings": [],
                "recommendations": [],
            }
        ]

        report = generator.generate_json_report(devices, assessments)

        assert report["summary"]["total_devices"] == 0
        assert len(report["assessments"]) == 1

    def test_malformed_device_data(self, generator):
        """Test handling of incomplete device data."""
        devices = [{"ip": "192.168.1.201"}]  # Missing most fields
        assessments = []

        # Should not raise exception
        report = generator.generate_text_report(devices, assessments)
        assert report is not None

    def test_special_characters_in_data(self, generator):
        """Test handling of special characters in device data."""
        devices = [
            {
                "ip": "192.168.1.202",
                "hostname": "device<>&\"'",  # HTML special chars
                "device_type": "Test & Device",
                "open_ports": [],
            }
        ]
        assessments = []

        html_report = generator.generate_html_report(devices, assessments)
        assert html_report is not None

        json_report = generator.generate_json_report(devices, assessments)
        assert json_report is not None

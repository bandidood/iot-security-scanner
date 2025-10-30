"""Security assessment module for IoT devices."""

from typing import Dict, List, Optional
from loguru import logger
from datetime import datetime


class SecurityAssessor:
    """Evaluate security risks and generate recommendations for IoT devices."""

    # Port risk levels
    HIGH_RISK_PORTS = {
        23: "Telnet (unencrypted)",
        21: "FTP (unencrypted)",
        445: "SMB (vulnerable to attacks)",
        139: "NetBIOS (information disclosure)",
        69: "TFTP (unencrypted)",
        513: "rlogin (unencrypted)",
        514: "rsh (unencrypted)",
    }

    MEDIUM_RISK_PORTS = {
        80: "HTTP (unencrypted web)",
        8080: "HTTP Alt (unencrypted)",
        3389: "RDP (brute-force target)",
        5900: "VNC (weak authentication)",
        1900: "UPnP (security risks)",
    }

    # IoT protocols that should be secured
    IOT_PROTOCOLS = {
        1883: {"name": "MQTT", "secure_port": 8883, "protocol": "MQTT over TLS"},
        5683: {"name": "CoAP", "secure_port": 5684, "protocol": "CoAP over DTLS"},
        80: {"name": "HTTP", "secure_port": 443, "protocol": "HTTPS"},
    }

    def __init__(self):
        """Initialize the security assessor."""
        logger.info("SecurityAssessor initialized")

    def assess_device(self, device: Dict) -> Dict:
        """
        Perform comprehensive security assessment on a device.

        Args:
            device: Device information dictionary

        Returns:
            Assessment results with risk scores and recommendations
        """
        logger.info(f"Assessing device: {device.get('ip')}")

        assessment = {
            "device_ip": device.get("ip"),
            "device_type": device.get("device_type"),
            "timestamp": datetime.utcnow().isoformat(),
            "risk_score": 0,
            "risk_level": "LOW",
            "findings": [],
            "recommendations": [],
            "compliance_issues": [],
        }

        # Analyze open ports
        self._assess_ports(device, assessment)

        # Analyze protocols
        self._assess_protocols(device, assessment)

        # Assess vulnerabilities
        self._assess_vulnerabilities(device, assessment)

        # Check for misconfigurations
        self._assess_configuration(device, assessment)

        # Calculate final risk score and level
        self._calculate_risk_level(assessment)

        # Generate recommendations
        self._generate_recommendations(assessment)

        logger.info(
            f"Assessment complete for {device.get('ip')}: "
            f"Risk Level = {assessment['risk_level']}, "
            f"Score = {assessment['risk_score']}"
        )

        return assessment

    def _assess_ports(self, device: Dict, assessment: Dict) -> None:
        """
        Assess security risks based on open ports.

        Args:
            device: Device information
            assessment: Assessment results to update
        """
        open_ports = device.get("open_ports", [])

        for port_info in open_ports:
            port = port_info.get("port")
            service = port_info.get("service", "unknown")

            # Check high-risk ports
            if port in self.HIGH_RISK_PORTS:
                assessment["risk_score"] += 30
                assessment["findings"].append(
                    {
                        "severity": "HIGH",
                        "category": "Insecure Protocol",
                        "description": f"Port {port} ({self.HIGH_RISK_PORTS[port]}) is open",
                        "port": port,
                        "service": service,
                    }
                )

            # Check medium-risk ports
            elif port in self.MEDIUM_RISK_PORTS:
                assessment["risk_score"] += 15
                assessment["findings"].append(
                    {
                        "severity": "MEDIUM",
                        "category": "Potentially Insecure",
                        "description": f"Port {port} ({self.MEDIUM_RISK_PORTS[port]}) is open",
                        "port": port,
                        "service": service,
                    }
                )

        # Check for excessive open ports
        if len(open_ports) > 10:
            assessment["risk_score"] += 10
            assessment["findings"].append(
                {
                    "severity": "MEDIUM",
                    "category": "Configuration",
                    "description": f"Device has {len(open_ports)} open ports (excessive exposure)",
                }
            )

    def _assess_protocols(self, device: Dict, assessment: Dict) -> None:
        """
        Assess IoT protocols and their security.

        Args:
            device: Device information
            assessment: Assessment results to update
        """
        open_ports = device.get("open_ports", [])
        port_numbers = [p.get("port") for p in open_ports]

        for port, protocol_info in self.IOT_PROTOCOLS.items():
            if port in port_numbers:
                secure_port = protocol_info["secure_port"]

                # Check if secure alternative is also available
                if secure_port not in port_numbers:
                    assessment["risk_score"] += 20
                    assessment["findings"].append(
                        {
                            "severity": "HIGH",
                            "category": "Unencrypted Protocol",
                            "description": f"{protocol_info['name']} on port {port} without secure alternative",
                            "recommendation": f"Enable {protocol_info['protocol']} on port {secure_port}",
                        }
                    )

    def _assess_vulnerabilities(self, device: Dict, assessment: Dict) -> None:
        """
        Assess known vulnerabilities from Shodan or CVE databases.

        Args:
            device: Device information
            assessment: Assessment results to update
        """
        shodan_data = device.get("shodan_data", {})
        vulnerabilities = shodan_data.get("vulns", [])

        for vuln in vulnerabilities:
            # Parse CVE and CVSS scores
            cvss_score = vuln.get("cvss", 0)

            if cvss_score >= 9.0:
                severity = "CRITICAL"
                risk_addition = 40
            elif cvss_score >= 7.0:
                severity = "HIGH"
                risk_addition = 30
            elif cvss_score >= 4.0:
                severity = "MEDIUM"
                risk_addition = 15
            else:
                severity = "LOW"
                risk_addition = 5

            assessment["risk_score"] += risk_addition
            assessment["findings"].append(
                {
                    "severity": severity,
                    "category": "Known Vulnerability",
                    "description": vuln.get("description", "Unknown vulnerability"),
                    "cve_id": vuln.get("cve_id"),
                    "cvss_score": cvss_score,
                }
            )

    def _assess_configuration(self, device: Dict, assessment: Dict) -> None:
        """
        Check for common misconfigurations.

        Args:
            device: Device information
            assessment: Assessment results to update
        """
        # Check for default credentials indicators
        open_ports = device.get("open_ports", [])

        for port_info in open_ports:
            product = port_info.get("product", "").lower()
            version = port_info.get("version", "").lower()

            # Check for outdated firmware indicators
            if "old" in version or "legacy" in version:
                assessment["risk_score"] += 15
                assessment["findings"].append(
                    {
                        "severity": "MEDIUM",
                        "category": "Outdated Software",
                        "description": f"Potentially outdated software detected: {product} {version}",
                    }
                )

        # Check for common IoT device patterns that suggest default config
        device_type = device.get("device_type", "").lower()
        if any(
            keyword in device_type
            for keyword in ["camera", "router", "smart", "sensor"]
        ):
            # If no hostname is set or it's generic
            hostname = device.get("hostname", "").lower()
            if not hostname or any(
                generic in hostname for generic in ["localhost", "unknown", "device"]
            ):
                assessment["risk_score"] += 10
                assessment["compliance_issues"].append(
                    {
                        "issue": "Default Configuration",
                        "description": "Device may be using default settings",
                    }
                )

    def _calculate_risk_level(self, assessment: Dict) -> None:
        """
        Calculate final risk level based on risk score.

        Args:
            assessment: Assessment results to update
        """
        score = assessment["risk_score"]

        if score >= 80:
            assessment["risk_level"] = "CRITICAL"
        elif score >= 50:
            assessment["risk_level"] = "HIGH"
        elif score >= 25:
            assessment["risk_level"] = "MEDIUM"
        else:
            assessment["risk_level"] = "LOW"

    def _generate_recommendations(self, assessment: Dict) -> None:
        """
        Generate security recommendations based on findings.

        Args:
            assessment: Assessment results to update
        """
        recommendations = []
        findings = assessment["findings"]

        # Group findings by category
        categories = {}
        for finding in findings:
            category = finding.get("category")
            if category not in categories:
                categories[category] = []
            categories[category].append(finding)

        # Generate recommendations per category
        if "Insecure Protocol" in categories:
            recommendations.append(
                {
                    "priority": "HIGH",
                    "action": "Disable Insecure Protocols",
                    "details": "Disable Telnet, FTP, and other unencrypted protocols. Use SSH and SFTP instead.",
                    "affected_items": len(categories["Insecure Protocol"]),
                }
            )

        if "Unencrypted Protocol" in categories:
            recommendations.append(
                {
                    "priority": "HIGH",
                    "action": "Enable Encryption",
                    "details": "Enable TLS/SSL for all IoT protocols (MQTT over TLS, CoAP over DTLS, HTTPS)",
                    "affected_items": len(categories["Unencrypted Protocol"]),
                }
            )

        if "Known Vulnerability" in categories:
            recommendations.append(
                {
                    "priority": "CRITICAL",
                    "action": "Patch Vulnerabilities",
                    "details": "Update firmware and software to patch known CVEs",
                    "affected_items": len(categories["Known Vulnerability"]),
                }
            )

        if "Configuration" in categories:
            recommendations.append(
                {
                    "priority": "MEDIUM",
                    "action": "Review Configuration",
                    "details": "Review and harden device configuration, close unnecessary ports",
                    "affected_items": len(categories["Configuration"]),
                }
            )

        if "Outdated Software" in categories:
            recommendations.append(
                {
                    "priority": "HIGH",
                    "action": "Update Software",
                    "details": "Update all devices to latest stable firmware versions",
                    "affected_items": len(categories["Outdated Software"]),
                }
            )

        # General recommendations
        recommendations.append(
            {
                "priority": "MEDIUM",
                "action": "Network Segmentation",
                "details": "Isolate IoT devices in a separate VLAN with restricted access",
            }
        )

        recommendations.append(
            {
                "priority": "MEDIUM",
                "action": "Monitor and Log",
                "details": "Implement continuous monitoring and centralized logging for IoT devices",
            }
        )

        assessment["recommendations"] = recommendations

    def generate_summary_report(self, assessments: List[Dict]) -> Dict:
        """
        Generate a summary report from multiple device assessments.

        Args:
            assessments: List of device assessment results

        Returns:
            Summary report with statistics and aggregate recommendations
        """
        summary = {
            "total_devices": len(assessments),
            "risk_distribution": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
            "common_issues": {},
            "top_recommendations": [],
            "compliance_summary": {"compliant": 0, "issues": 0},
        }

        # Analyze risk distribution
        for assessment in assessments:
            risk_level = assessment.get("risk_level", "LOW")
            summary["risk_distribution"][risk_level] += 1

            # Count compliance issues
            if assessment.get("compliance_issues"):
                summary["compliance_summary"]["issues"] += 1
            else:
                summary["compliance_summary"]["compliant"] += 1

            # Aggregate common issues
            for finding in assessment.get("findings", []):
                category = finding.get("category")
                if category not in summary["common_issues"]:
                    summary["common_issues"][category] = 0
                summary["common_issues"][category] += 1

        # Sort issues by frequency
        summary["common_issues"] = dict(
            sorted(
                summary["common_issues"].items(), key=lambda x: x[1], reverse=True
            )
        )

        return summary

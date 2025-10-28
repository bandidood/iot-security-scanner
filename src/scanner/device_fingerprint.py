"""Device fingerprinting for IoT device classification."""

from typing import Dict, List, Optional
from loguru import logger


class DeviceFingerprint:
    """Classify and fingerprint IoT devices."""

    # Known IoT device signatures
    DEVICE_SIGNATURES = {
        "camera": {
            "keywords": ["camera", "ipcam", "webcam", "dvr", "nvr", "hikvision", "dahua"],
            "ports": [554, 8000, 8080],
            "services": ["rtsp", "http"],
        },
        "smart_plug": {
            "keywords": ["plug", "switch", "outlet", "tp-link", "wemo"],
            "ports": [9999, 55443],
            "services": ["upnp"],
        },
        "smart_speaker": {
            "keywords": ["alexa", "echo", "google home", "nest"],
            "ports": [8008, 8009],
            "services": ["mdns", "upnp"],
        },
        "thermostat": {
            "keywords": ["thermostat", "nest", "ecobee", "honeywell"],
            "ports": [80, 443],
            "services": ["http", "https"],
        },
        "router": {
            "keywords": ["router", "gateway", "access point"],
            "ports": [22, 23, 80, 443, 8080],
            "services": ["ssh", "telnet", "http", "https"],
        },
        "sensor": {
            "keywords": ["sensor", "arduino", "raspberry pi", "esp8266", "esp32"],
            "ports": [1883, 5683],
            "services": ["mqtt", "coap"],
        },
        "printer": {
            "keywords": ["printer", "print server"],
            "ports": [515, 631, 9100],
            "services": ["lpd", "ipp", "jetdirect"],
        },
        "nas": {
            "keywords": ["nas", "storage", "synology", "qnap"],
            "ports": [139, 445, 5000, 5001],
            "services": ["smb", "http", "https"],
        },
    }

    def __init__(self):
        """Initialize device fingerprinter."""
        logger.info("DeviceFingerprint initialized")

    def classify_device(self, device_info: Dict) -> Dict:
        """
        Classify an IoT device based on its fingerprint.

        Args:
            device_info: Device information from network scan

        Returns:
            Classification results with confidence score
        """
        classifications = []

        for device_type, signature in self.DEVICE_SIGNATURES.items():
            confidence = self._calculate_confidence(device_info, signature)
            if confidence > 0:
                classifications.append(
                    {"type": device_type, "confidence": confidence}
                )

        # Sort by confidence
        classifications.sort(key=lambda x: x["confidence"], reverse=True)

        result = {
            "ip": device_info.get("ip"),
            "classifications": classifications,
            "primary_type": (
                classifications[0]["type"] if classifications else "unknown"
            ),
            "confidence": (
                classifications[0]["confidence"] if classifications else 0
            ),
        }

        logger.debug(f"Device {device_info.get('ip')} classified as: {result['primary_type']}")
        return result

    def _calculate_confidence(self, device_info: Dict, signature: Dict) -> float:
        """
        Calculate confidence score for device classification.

        Args:
            device_info: Device information
            signature: Device signature to match against

        Returns:
            Confidence score (0-100)
        """
        score = 0.0
        max_score = 100.0

        # Check keywords in hostname, product, and service names
        text_fields = [
            device_info.get("hostname", ""),
            str(device_info.get("os_info", {})),
        ]

        for port_info in device_info.get("open_ports", []):
            text_fields.extend(
                [
                    port_info.get("product", ""),
                    port_info.get("service", ""),
                    port_info.get("extrainfo", ""),
                ]
            )

        text = " ".join(text_fields).lower()

        # Keyword matching (40 points max)
        keyword_matches = sum(
            1 for keyword in signature["keywords"] if keyword in text
        )
        if keyword_matches > 0:
            score += min(40, keyword_matches * 15)

        # Port matching (30 points max)
        open_ports = [p["port"] for p in device_info.get("open_ports", [])]
        port_matches = sum(1 for port in signature["ports"] if port in open_ports)
        if port_matches > 0:
            score += min(30, port_matches * 15)

        # Service matching (30 points max)
        open_services = [
            p["service"].lower() for p in device_info.get("open_ports", [])
        ]
        service_matches = sum(
            1 for service in signature["services"] if service in open_services
        )
        if service_matches > 0:
            score += min(30, service_matches * 15)

        return min(score, max_score)

    def extract_vendor_info(self, device_info: Dict) -> Optional[Dict]:
        """
        Extract vendor information from device fingerprint.

        Args:
            device_info: Device information

        Returns:
            Vendor information if identified
        """
        vendors = {
            "hikvision": "Hikvision",
            "dahua": "Dahua Technology",
            "tp-link": "TP-Link",
            "d-link": "D-Link",
            "netgear": "Netgear",
            "cisco": "Cisco Systems",
            "ubiquiti": "Ubiquiti Networks",
            "synology": "Synology",
            "qnap": "QNAP Systems",
            "samsung": "Samsung",
            "lg": "LG Electronics",
            "xiaomi": "Xiaomi",
            "amazon": "Amazon",
            "google": "Google",
            "nest": "Google Nest",
        }

        # Check all text fields for vendor names
        text_fields = [
            device_info.get("hostname", ""),
            str(device_info.get("os_info", {})),
        ]

        for port_info in device_info.get("open_ports", []):
            text_fields.extend(
                [
                    port_info.get("product", ""),
                    port_info.get("extrainfo", ""),
                ]
            )

        text = " ".join(text_fields).lower()

        for key, vendor_name in vendors.items():
            if key in text:
                return {"name": vendor_name, "identifier": key}

        return None

    def identify_security_risks(self, device_info: Dict) -> List[Dict]:
        """
        Identify potential security risks based on device fingerprint.

        Args:
            device_info: Device information

        Returns:
            List of identified security risks
        """
        risks = []

        # Check for insecure protocols
        for port_info in device_info.get("open_ports", []):
            service = port_info.get("service", "").lower()
            port = port_info.get("port")

            # Telnet
            if service == "telnet" or port == 23:
                risks.append(
                    {
                        "type": "insecure_protocol",
                        "severity": "high",
                        "description": "Telnet service detected (unencrypted)",
                        "port": port,
                    }
                )

            # HTTP
            if service == "http" or port == 80:
                risks.append(
                    {
                        "type": "insecure_protocol",
                        "severity": "medium",
                        "description": "HTTP service detected (unencrypted)",
                        "port": port,
                    }
                )

            # FTP
            if service == "ftp" or port == 21:
                risks.append(
                    {
                        "type": "insecure_protocol",
                        "severity": "high",
                        "description": "FTP service detected (unencrypted)",
                        "port": port,
                    }
                )

        # Check for default ports in unusual combinations
        open_ports = [p["port"] for p in device_info.get("open_ports", [])]
        
        # Many open ports could indicate misconfiguration
        if len(open_ports) > 10:
            risks.append(
                {
                    "type": "misconfiguration",
                    "severity": "medium",
                    "description": f"Many open ports detected ({len(open_ports)})",
                    "port": None,
                }
            )

        return risks

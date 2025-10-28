"""Network scanner for IoT device discovery using Nmap."""

import nmap
from typing import List, Dict, Optional
from loguru import logger
import ipaddress


class NetworkScanner:
    """Scan networks for IoT devices using Nmap."""

    def __init__(self, timeout: int = 300):
        """
        Initialize the network scanner.

        Args:
            timeout: Maximum scan timeout in seconds
        """
        self.scanner = nmap.PortScanner()
        self.timeout = timeout
        logger.info("NetworkScanner initialized")

    def scan_network(
        self,
        target: str,
        ports: str = "22,23,80,443,1883,5683,8080,8883",
        arguments: str = "-sV -O --osscan-guess",
    ) -> Dict:
        """
        Scan a network range for IoT devices.

        Args:
            target: IP address, range (192.168.1.0/24), or hostname
            ports: Comma-separated list of ports to scan
            arguments: Additional Nmap arguments

        Returns:
            Dictionary containing scan results
        """
        logger.info(f"Starting scan on target: {target}")

        try:
            # Validate target
            self._validate_target(target)

            # Perform scan
            scan_args = f"-p {ports} {arguments}"
            self.scanner.scan(hosts=target, arguments=scan_args)

            results = self._parse_scan_results()
            logger.info(f"Scan completed. Found {len(results)} devices")

            return {
                "target": target,
                "scan_info": self.scanner.scaninfo(),
                "devices": results,
            }

        except Exception as e:
            logger.error(f"Scan failed: {str(e)}")
            raise

    def _validate_target(self, target: str) -> None:
        """
        Validate the target IP or network range.

        Args:
            target: Target to validate

        Raises:
            ValueError: If target is invalid
        """
        try:
            # Try to parse as IP network
            ipaddress.ip_network(target, strict=False)
        except ValueError:
            # If not a valid network, check if it's a valid hostname
            if not target.replace(".", "").replace("-", "").isalnum():
                raise ValueError(f"Invalid target: {target}")

    def _parse_scan_results(self) -> List[Dict]:
        """
        Parse Nmap scan results into structured data.

        Returns:
            List of discovered devices with their details
        """
        devices = []

        for host in self.scanner.all_hosts():
            if self.scanner[host].state() != "up":
                continue

            device_info = {
                "ip": host,
                "hostname": self.scanner[host].hostname(),
                "state": self.scanner[host].state(),
                "protocols": list(self.scanner[host].all_protocols()),
                "open_ports": [],
                "os_info": {},
                "device_type": None,
            }

            # Extract port information
            for proto in device_info["protocols"]:
                ports = self.scanner[host][proto].keys()
                for port in ports:
                    port_info = self.scanner[host][proto][port]
                    if port_info["state"] == "open":
                        device_info["open_ports"].append(
                            {
                                "port": port,
                                "protocol": proto,
                                "service": port_info.get("name", "unknown"),
                                "product": port_info.get("product", ""),
                                "version": port_info.get("version", ""),
                                "extrainfo": port_info.get("extrainfo", ""),
                            }
                        )

            # Extract OS information
            if "osmatch" in self.scanner[host]:
                os_matches = self.scanner[host]["osmatch"]
                if os_matches:
                    best_match = os_matches[0]
                    device_info["os_info"] = {
                        "name": best_match.get("name", "Unknown"),
                        "accuracy": best_match.get("accuracy", 0),
                        "type": best_match.get("osclass", [{}])[0].get(
                            "type", "unknown"
                        ),
                    }

            # Identify potential IoT devices
            device_info["device_type"] = self._identify_iot_device(device_info)

            devices.append(device_info)

        return devices

    def _identify_iot_device(self, device_info: Dict) -> Optional[str]:
        """
        Identify if a device is likely an IoT device based on fingerprinting.

        Args:
            device_info: Device information dictionary

        Returns:
            Device type string if IoT device identified, None otherwise
        """
        # Common IoT ports and services
        iot_indicators = {
            1883: "MQTT Broker",  # MQTT
            5683: "CoAP Device",  # CoAP
            8883: "MQTT TLS Broker",  # MQTT over TLS
            8080: "Web Interface",  # Common for IoT web interfaces
            554: "IP Camera",  # RTSP
            5000: "UPnP Device",  # UPnP
        }

        # Check for IoT-specific ports
        for port_info in device_info["open_ports"]:
            port = port_info["port"]
            if port in iot_indicators:
                return iot_indicators[port]

            # Check service names
            service = port_info["service"].lower()
            product = port_info["product"].lower()

            if any(
                keyword in service or keyword in product
                for keyword in [
                    "camera",
                    "iot",
                    "sensor",
                    "mqtt",
                    "coap",
                    "upnp",
                    "smart",
                    "automation",
                ]
            ):
                return f"IoT Device ({product or service})"

        # Check OS information
        if device_info["os_info"]:
            os_name = device_info["os_info"].get("name", "").lower()
            if any(
                keyword in os_name
                for keyword in ["embedded", "iot", "router", "camera", "sensor"]
            ):
                return f"IoT Device (OS: {device_info['os_info']['name']})"

        return None

    def quick_scan(self, target: str) -> Dict:
        """
        Perform a quick scan with minimal port range.

        Args:
            target: IP address or network range

        Returns:
            Scan results dictionary
        """
        logger.info(f"Starting quick scan on: {target}")
        return self.scan_network(target, ports="80,443,1883", arguments="-T4 -F")

    def deep_scan(self, target: str) -> Dict:
        """
        Perform a comprehensive deep scan.

        Args:
            target: IP address or network range

        Returns:
            Detailed scan results
        """
        logger.info(f"Starting deep scan on: {target}")
        return self.scan_network(
            target, ports="1-65535", arguments="-sV -O -A --osscan-guess -T4"
        )

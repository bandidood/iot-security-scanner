"""Shodan API client for IoT device vulnerability enrichment."""

import shodan
from typing import Dict, List, Optional
from loguru import logger


class ShodanClient:
    """Interface for Shodan API to enrich IoT device data."""

    def __init__(self, api_key: str):
        """
        Initialize Shodan API client.

        Args:
            api_key: Shodan API key

        Raises:
            ValueError: If API key is invalid
        """
        if not api_key or api_key == "your_shodan_api_key_here":
            raise ValueError("Valid Shodan API key required")

        self.api = shodan.Shodan(api_key)
        logger.info("ShodanClient initialized")

    def lookup_host(self, ip: str) -> Optional[Dict]:
        """
        Look up detailed information about a host on Shodan.

        Args:
            ip: IP address to lookup

        Returns:
            Host information or None if not found
        """
        try:
            logger.info(f"Looking up host: {ip}")
            host_info = self.api.host(ip)

            return {
                "ip": host_info.get("ip_str"),
                "hostnames": host_info.get("hostnames", []),
                "organization": host_info.get("org", "Unknown"),
                "os": host_info.get("os"),
                "ports": host_info.get("ports", []),
                "services": self._parse_services(host_info.get("data", [])),
                "vulnerabilities": host_info.get("vulns", []),
                "tags": host_info.get("tags", []),
                "last_update": host_info.get("last_update"),
                "country": host_info.get("country_name"),
                "city": host_info.get("city"),
                "isp": host_info.get("isp"),
            }

        except shodan.APIError as e:
            if "No information available" in str(e):
                logger.warning(f"No Shodan data for {ip}")
                return None
            logger.error(f"Shodan API error for {ip}: {str(e)}")
            raise
        except Exception as e:
            logger.error(f"Unexpected error looking up {ip}: {str(e)}")
            raise

    def _parse_services(self, data: List[Dict]) -> List[Dict]:
        """
        Parse service information from Shodan data.

        Args:
            data: Raw service data from Shodan

        Returns:
            Parsed service information
        """
        services = []

        for service in data:
            services.append(
                {
                    "port": service.get("port"),
                    "protocol": service.get("transport", "tcp"),
                    "product": service.get("product"),
                    "version": service.get("version"),
                    "banner": service.get("data", "")[:200],  # Truncate long banners
                    "cpe": service.get("cpe", []),
                }
            )

        return services

    def search_iot_devices(
        self, query: str, limit: int = 100
    ) -> List[Dict]:
        """
        Search for IoT devices matching a query.

        Args:
            query: Shodan search query
            limit: Maximum number of results

        Returns:
            List of matching devices
        """
        try:
            logger.info(f"Searching Shodan: {query}")
            results = self.api.search(query, limit=limit)

            devices = []
            for result in results["matches"]:
                devices.append(
                    {
                        "ip": result.get("ip_str"),
                        "port": result.get("port"),
                        "organization": result.get("org"),
                        "hostnames": result.get("hostnames", []),
                        "domains": result.get("domains", []),
                        "data": result.get("data", "")[:200],
                        "timestamp": result.get("timestamp"),
                    }
                )

            logger.info(f"Found {len(devices)} devices")
            return devices

        except shodan.APIError as e:
            logger.error(f"Shodan search error: {str(e)}")
            raise

    def get_vulnerabilities(self, ip: str) -> List[Dict]:
        """
        Get known vulnerabilities for a specific IP.

        Args:
            ip: IP address

        Returns:
            List of CVEs and vulnerability information
        """
        try:
            host_info = self.api.host(ip)
            vulns = host_info.get("vulns", [])

            vulnerability_details = []
            for cve in vulns:
                try:
                    # Get CVE details
                    cve_info = self.api.exploits.search(cve, limit=1)
                    if cve_info["matches"]:
                        vuln_data = cve_info["matches"][0]
                        vulnerability_details.append(
                            {
                                "cve": cve,
                                "description": vuln_data.get("description", ""),
                                "cvss": vuln_data.get("cvss"),
                                "references": vuln_data.get("references", []),
                            }
                        )
                    else:
                        vulnerability_details.append(
                            {"cve": cve, "description": "No details available"}
                        )
                except Exception as e:
                    logger.warning(f"Could not fetch details for {cve}: {str(e)}")
                    vulnerability_details.append(
                        {"cve": cve, "description": "Error fetching details"}
                    )

            return vulnerability_details

        except shodan.APIError as e:
            logger.error(f"Error fetching vulnerabilities for {ip}: {str(e)}")
            return []

    def enrich_device_data(self, device_info: Dict) -> Dict:
        """
        Enrich local device data with Shodan information.

        Args:
            device_info: Device information from local scan

        Returns:
            Enriched device information
        """
        ip = device_info.get("ip")
        if not ip:
            logger.warning("No IP address provided for enrichment")
            return device_info

        try:
            shodan_data = self.lookup_host(ip)
            if not shodan_data:
                logger.info(f"No Shodan data available for {ip}")
                device_info["shodan_enriched"] = False
                return device_info

            # Merge Shodan data with existing device info
            device_info["shodan_enriched"] = True
            device_info["shodan_data"] = shodan_data
            device_info["organization"] = shodan_data.get("organization")
            device_info["location"] = {
                "country": shodan_data.get("country"),
                "city": shodan_data.get("city"),
            }
            device_info["isp"] = shodan_data.get("isp")

            # Add vulnerability information
            if shodan_data.get("vulnerabilities"):
                device_info["known_vulnerabilities"] = self.get_vulnerabilities(ip)

            logger.info(f"Successfully enriched data for {ip}")
            return device_info

        except Exception as e:
            logger.error(f"Failed to enrich device data for {ip}: {str(e)}")
            device_info["shodan_enriched"] = False
            device_info["shodan_error"] = str(e)
            return device_info

    def get_api_info(self) -> Dict:
        """
        Get information about API key and usage.

        Returns:
            API information including usage statistics
        """
        try:
            info = self.api.info()
            return {
                "query_credits": info.get("query_credits"),
                "scan_credits": info.get("scan_credits"),
                "telnet": info.get("telnet"),
                "plan": info.get("plan"),
                "https": info.get("https"),
                "unlocked": info.get("unlocked"),
            }
        except shodan.APIError as e:
            logger.error(f"Error fetching API info: {str(e)}")
            raise

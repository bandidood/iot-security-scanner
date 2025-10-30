"""Report generation module for IoT security assessments."""

from typing import List, Dict, Optional
from datetime import datetime
from loguru import logger
import json


class ReportGenerator:
    """Generate security assessment reports in various formats."""

    def __init__(self):
        """Initialize the report generator."""
        logger.info("ReportGenerator initialized")

    def generate_text_report(
        self, devices: List[Dict], assessments: List[Dict], output_file: Optional[str] = None
    ) -> str:
        """
        Generate a text-based security report.

        Args:
            devices: List of scanned devices
            assessments: List of security assessments
            output_file: Optional file path to save the report

        Returns:
            Report as text string
        """
        logger.info("Generating text report")
        
        report_lines = []
        report_lines.append("=" * 80)
        report_lines.append("IoT SECURITY ASSESSMENT REPORT".center(80))
        report_lines.append("=" * 80)
        report_lines.append(f"\nReport Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}\n")
        
        # Executive Summary
        report_lines.append("\n" + "=" * 80)
        report_lines.append("EXECUTIVE SUMMARY")
        report_lines.append("=" * 80)
        
        total_devices = len(devices)
        report_lines.append(f"\nTotal Devices Scanned: {total_devices}")
        
        if assessments:
            risk_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
            for assessment in assessments:
                risk_level = assessment.get("risk_level", "LOW")
                risk_counts[risk_level] += 1
            
            report_lines.append("\nRisk Distribution:")
            report_lines.append(f"  🔴 Critical: {risk_counts['CRITICAL']}")
            report_lines.append(f"  🟠 High:     {risk_counts['HIGH']}")
            report_lines.append(f"  🟡 Medium:   {risk_counts['MEDIUM']}")
            report_lines.append(f"  🟢 Low:      {risk_counts['LOW']}")
        
        # Device Details
        report_lines.append("\n\n" + "=" * 80)
        report_lines.append("DEVICE INVENTORY")
        report_lines.append("=" * 80)
        
        for i, device in enumerate(devices, 1):
            report_lines.append(f"\n[{i}] Device: {device.get('ip', 'Unknown')}")
            report_lines.append(f"    Hostname: {device.get('hostname', 'N/A')}")
            report_lines.append(f"    Type: {device.get('device_type', 'Unknown')}")
            
            open_ports = device.get('open_ports', [])
            if open_ports:
                port_str = ", ".join([f"{p['port']}/{p['protocol']}" for p in open_ports[:10]])
                if len(open_ports) > 10:
                    port_str += f" ... (+{len(open_ports) - 10} more)"
                report_lines.append(f"    Open Ports: {port_str}")
            
            # Find corresponding assessment
            assessment = next(
                (a for a in assessments if a.get("device_ip") == device.get("ip")),
                None
            )
            
            if assessment:
                risk_level = assessment.get("risk_level", "UNKNOWN")
                risk_score = assessment.get("risk_score", 0)
                
                risk_emoji = {
                    "CRITICAL": "🔴",
                    "HIGH": "🟠",
                    "MEDIUM": "🟡",
                    "LOW": "🟢"
                }.get(risk_level, "⚪")
                
                report_lines.append(f"    Risk: {risk_emoji} {risk_level} (Score: {risk_score})")
                
                findings = assessment.get("findings", [])
                if findings:
                    report_lines.append(f"    Issues: {len(findings)} findings")
        
        # Security Findings
        if assessments:
            report_lines.append("\n\n" + "=" * 80)
            report_lines.append("SECURITY FINDINGS")
            report_lines.append("=" * 80)
            
            for assessment in assessments:
                device_ip = assessment.get("device_ip")
                findings = assessment.get("findings", [])
                
                if not findings:
                    continue
                
                report_lines.append(f"\n📱 Device: {device_ip}")
                report_lines.append(f"   Risk Level: {assessment.get('risk_level')}")
                
                # Group findings by severity
                critical = [f for f in findings if f.get("severity") == "CRITICAL"]
                high = [f for f in findings if f.get("severity") == "HIGH"]
                medium = [f for f in findings if f.get("severity") == "MEDIUM"]
                low = [f for f in findings if f.get("severity") == "LOW"]
                
                for severity, findings_list in [
                    ("CRITICAL", critical), ("HIGH", high), ("MEDIUM", medium), ("LOW", low)
                ]:
                    if findings_list:
                        report_lines.append(f"\n   {severity} Severity:")
                        for finding in findings_list:
                            report_lines.append(f"     • {finding.get('description')}")
                            if finding.get("cve_id"):
                                report_lines.append(f"       CVE: {finding.get('cve_id')} (CVSS: {finding.get('cvss_score')})")
        
        # Recommendations
        if assessments:
            report_lines.append("\n\n" + "=" * 80)
            report_lines.append("RECOMMENDATIONS")
            report_lines.append("=" * 80)
            
            # Collect all unique recommendations
            all_recommendations = {}
            for assessment in assessments:
                for rec in assessment.get("recommendations", []):
                    action = rec.get("action")
                    if action not in all_recommendations:
                        all_recommendations[action] = rec
            
            # Sort by priority
            priority_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
            sorted_recs = sorted(
                all_recommendations.values(),
                key=lambda x: priority_order.get(x.get("priority", "MEDIUM"), 2)
            )
            
            for i, rec in enumerate(sorted_recs, 1):
                priority = rec.get("priority", "MEDIUM")
                action = rec.get("action")
                details = rec.get("details")
                
                report_lines.append(f"\n[{i}] {action} (Priority: {priority})")
                report_lines.append(f"    {details}")
                
                if "affected_items" in rec:
                    report_lines.append(f"    Affected devices/items: {rec['affected_items']}")
        
        # Footer
        report_lines.append("\n\n" + "=" * 80)
        report_lines.append("END OF REPORT")
        report_lines.append("=" * 80)
        
        report = "\n".join(report_lines)
        
        if output_file:
            with open(output_file, 'w') as f:
                f.write(report)
            logger.info(f"Text report saved to {output_file}")
        
        return report

    def generate_json_report(
        self,
        devices: List[Dict],
        assessments: List[Dict],
        output_file: Optional[str] = None
    ) -> Dict:
        """
        Generate a JSON-formatted security report.

        Args:
            devices: List of scanned devices
            assessments: List of security assessments
            output_file: Optional file path to save the report

        Returns:
            Report as dictionary
        """
        logger.info("Generating JSON report")
        
        # Calculate statistics
        risk_distribution = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        total_findings = 0
        
        for assessment in assessments:
            risk_level = assessment.get("risk_level", "LOW")
            risk_distribution[risk_level] += 1
            total_findings += len(assessment.get("findings", []))
        
        report = {
            "metadata": {
                "report_type": "IoT Security Assessment",
                "generated_at": datetime.utcnow().isoformat(),
                "version": "1.0"
            },
            "summary": {
                "total_devices": len(devices),
                "total_findings": total_findings,
                "risk_distribution": risk_distribution
            },
            "devices": [],
            "assessments": assessments
        }
        
        # Add device details
        for device in devices:
            device_data = {
                "ip": device.get("ip"),
                "hostname": device.get("hostname"),
                "device_type": device.get("device_type"),
                "open_ports": device.get("open_ports", []),
                "os_info": device.get("os_info", {}),
                "shodan_enriched": bool(device.get("shodan_data"))
            }
            
            # Find corresponding assessment
            assessment = next(
                (a for a in assessments if a.get("device_ip") == device.get("ip")),
                None
            )
            
            if assessment:
                device_data["risk_level"] = assessment.get("risk_level")
                device_data["risk_score"] = assessment.get("risk_score")
                device_data["findings_count"] = len(assessment.get("findings", []))
            
            report["devices"].append(device_data)
        
        if output_file:
            with open(output_file, 'w') as f:
                json.dump(report, f, indent=2, default=str)
            logger.info(f"JSON report saved to {output_file}")
        
        return report

    def generate_html_report(
        self,
        devices: List[Dict],
        assessments: List[Dict],
        output_file: Optional[str] = None
    ) -> str:
        """
        Generate an HTML security report with styling.

        Args:
            devices: List of scanned devices
            assessments: List of security assessments
            output_file: Optional file path to save the report

        Returns:
            Report as HTML string
        """
        logger.info("Generating HTML report")
        
        # Calculate statistics
        risk_distribution = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for assessment in assessments:
            risk_level = assessment.get("risk_level", "LOW")
            risk_distribution[risk_level] += 1
        
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>IoT Security Assessment Report</title>
    <style>
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
            background-color: #f5f5f5;
        }}
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 30px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
        }}
        .header h1 {{
            margin: 0;
            font-size: 32px;
        }}
        .header .timestamp {{
            opacity: 0.9;
            font-size: 14px;
            margin-top: 10px;
        }}
        .summary {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }}
        .summary-card {{
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        .summary-card h3 {{
            margin: 0 0 10px 0;
            color: #666;
            font-size: 14px;
            text-transform: uppercase;
        }}
        .summary-card .value {{
            font-size: 32px;
            font-weight: bold;
            color: #333;
        }}
        .risk-critical {{ color: #dc3545; }}
        .risk-high {{ color: #fd7e14; }}
        .risk-medium {{ color: #ffc107; }}
        .risk-low {{ color: #28a745; }}
        
        .section {{
            background: white;
            padding: 25px;
            border-radius: 8px;
            margin-bottom: 20px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        .section h2 {{
            margin-top: 0;
            color: #667eea;
            border-bottom: 2px solid #667eea;
            padding-bottom: 10px;
        }}
        .device-item {{
            border-left: 4px solid #667eea;
            padding: 15px;
            margin-bottom: 15px;
            background: #f8f9fa;
            border-radius: 4px;
        }}
        .device-item.critical {{ border-left-color: #dc3545; }}
        .device-item.high {{ border-left-color: #fd7e14; }}
        .device-item.medium {{ border-left-color: #ffc107; }}
        .device-item.low {{ border-left-color: #28a745; }}
        
        .badge {{
            display: inline-block;
            padding: 4px 8px;
            border-radius: 4px;
            font-size: 12px;
            font-weight: bold;
            margin-right: 5px;
        }}
        .badge.critical {{ background: #dc3545; color: white; }}
        .badge.high {{ background: #fd7e14; color: white; }}
        .badge.medium {{ background: #ffc107; color: #333; }}
        .badge.low {{ background: #28a745; color: white; }}
        
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 15px;
        }}
        th, td {{
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }}
        th {{
            background-color: #667eea;
            color: white;
        }}
        tr:hover {{
            background-color: #f5f5f5;
        }}
        .finding {{
            margin: 10px 0;
            padding: 10px;
            background: white;
            border-radius: 4px;
            border-left: 3px solid #667eea;
        }}
        .recommendation {{
            padding: 15px;
            margin: 10px 0;
            background: #e7f3ff;
            border-left: 4px solid #2196F3;
            border-radius: 4px;
        }}
        .recommendation.priority-critical {{ background: #ffe7e7; border-left-color: #dc3545; }}
        .recommendation.priority-high {{ background: #fff3e0; border-left-color: #fd7e14; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🔒 IoT Security Assessment Report</h1>
        <div class="timestamp">Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}</div>
    </div>
    
    <div class="summary">
        <div class="summary-card">
            <h3>Total Devices</h3>
            <div class="value">{len(devices)}</div>
        </div>
        <div class="summary-card">
            <h3>Critical Risk</h3>
            <div class="value risk-critical">{risk_distribution['CRITICAL']}</div>
        </div>
        <div class="summary-card">
            <h3>High Risk</h3>
            <div class="value risk-high">{risk_distribution['HIGH']}</div>
        </div>
        <div class="summary-card">
            <h3>Medium Risk</h3>
            <div class="value risk-medium">{risk_distribution['MEDIUM']}</div>
        </div>
        <div class="summary-card">
            <h3>Low Risk</h3>
            <div class="value risk-low">{risk_distribution['LOW']}</div>
        </div>
    </div>
    
    <div class="section">
        <h2>📱 Device Inventory</h2>
        <table>
            <thead>
                <tr>
                    <th>IP Address</th>
                    <th>Hostname</th>
                    <th>Device Type</th>
                    <th>Open Ports</th>
                    <th>Risk Level</th>
                </tr>
            </thead>
            <tbody>
"""
        
        for device in devices:
            assessment = next(
                (a for a in assessments if a.get("device_ip") == device.get("ip")),
                None
            )
            
            risk_level = assessment.get("risk_level", "UNKNOWN") if assessment else "UNKNOWN"
            risk_class = risk_level.lower()
            
            open_ports = device.get("open_ports", [])
            ports_str = ", ".join([str(p["port"]) for p in open_ports[:5]])
            if len(open_ports) > 5:
                ports_str += f" (+{len(open_ports) - 5})"
            
            html += f"""
                <tr>
                    <td>{device.get('ip', 'Unknown')}</td>
                    <td>{device.get('hostname', 'N/A')}</td>
                    <td>{device.get('device_type', 'Unknown')}</td>
                    <td>{ports_str if ports_str else 'None'}</td>
                    <td><span class="badge {risk_class}">{risk_level}</span></td>
                </tr>
"""
        
        html += """
            </tbody>
        </table>
    </div>
    
    <div class="section">
        <h2>🔍 Security Findings</h2>
"""
        
        for assessment in assessments:
            device_ip = assessment.get("device_ip")
            risk_level = assessment.get("risk_level", "LOW")
            findings = assessment.get("findings", [])
            
            if not findings:
                continue
            
            risk_class = risk_level.lower()
            
            html += f"""
        <div class="device-item {risk_class}">
            <strong>Device: {device_ip}</strong>
            <span class="badge {risk_class}">{risk_level}</span>
            <span style="color: #666; margin-left: 10px;">Risk Score: {assessment.get('risk_score', 0)}</span>
"""
            
            for finding in findings:
                severity = finding.get("severity", "LOW").lower()
                html += f"""
            <div class="finding">
                <span class="badge {severity}">{finding.get('severity')}</span>
                <strong>{finding.get('category', 'Unknown')}</strong>
                <p style="margin: 5px 0 0 0;">{finding.get('description')}</p>
"""
                if finding.get("cve_id"):
                    html += f"""
                <p style="margin: 5px 0 0 0; color: #666; font-size: 13px;">
                    CVE: {finding.get('cve_id')} | CVSS: {finding.get('cvss_score', 'N/A')}
                </p>
"""
                html += """
            </div>
"""
            
            html += """
        </div>
"""
        
        html += """
    </div>
    
    <div class="section">
        <h2>💡 Recommendations</h2>
"""
        
        # Collect unique recommendations
        all_recommendations = {}
        for assessment in assessments:
            for rec in assessment.get("recommendations", []):
                action = rec.get("action")
                if action not in all_recommendations:
                    all_recommendations[action] = rec
        
        # Sort by priority
        priority_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        sorted_recs = sorted(
            all_recommendations.values(),
            key=lambda x: priority_order.get(x.get("priority", "MEDIUM"), 2)
        )
        
        for rec in sorted_recs:
            priority = rec.get("priority", "MEDIUM").lower()
            html += f"""
        <div class="recommendation priority-{priority}">
            <strong>{rec.get('action')}</strong>
            <span class="badge {priority}">{rec.get('priority')}</span>
            <p style="margin: 5px 0 0 0;">{rec.get('details')}</p>
"""
            if "affected_items" in rec:
                html += f"""
            <p style="margin: 5px 0 0 0; color: #666; font-size: 13px;">
                Affected items: {rec['affected_items']}
            </p>
"""
            html += """
        </div>
"""
        
        html += """
    </div>
    
    <div style="text-align: center; padding: 20px; color: #666; font-size: 14px;">
        <p>IoT Security Scanner v1.0 | Report generated automatically</p>
    </div>
</body>
</html>
"""
        
        if output_file:
            with open(output_file, 'w') as f:
                f.write(html)
            logger.info(f"HTML report saved to {output_file}")
        
        return html

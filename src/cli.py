#!/usr/bin/env python3
"""Command-line interface for IoT Security Scanner."""

import click
import os
from dotenv import load_dotenv
from loguru import logger
import sys

# Load environment variables
load_dotenv()

# Configure logger
logger.remove()
logger.add(sys.stderr, level=os.getenv("LOG_LEVEL", "INFO"))
logger.add("logs/iot_scanner.log", rotation="10 MB", retention="30 days")


@click.group()
@click.version_option(version="0.1.0")
def cli():
    """IoT Security Scanner - Discover and assess IoT devices in enterprise networks."""
    pass


@cli.command()
@click.argument("target")
@click.option("--type", "-t", type=click.Choice(["quick", "standard", "deep"]), default="standard", help="Scan type")
@click.option("--enrich/--no-enrich", default=False, help="Enrich with Shodan data")
@click.option("--assess/--no-assess", default=True, help="Perform security assessment")
@click.option("--output", "-o", type=click.Path(), help="Output file for results")
def scan(target, type, enrich, assess, output):
    """Scan a network range for IoT devices."""
    from scanner import NetworkScanner
    from database import Database
    from assessment.security_assessor import SecurityAssessor
    
    click.echo(f"🔍 Starting {type} scan on target: {target}")
    
    scanner = NetworkScanner()
    
    if type == "quick":
        results = scanner.quick_scan(target)
    elif type == "deep":
        results = scanner.deep_scan(target)
    else:
        results = scanner.scan_network(target)
    
    devices = results.get("devices", [])
    click.echo(f"✓ Scan complete. Found {len(devices)} devices")
    
    # Enrich with Shodan if requested
    if enrich:
        api_key = os.getenv("SHODAN_API_KEY")
        if api_key:
            from shodan import ShodanClient
            click.echo("🌐 Enriching with Shodan data...")
            shodan = ShodanClient(api_key)
            for device in devices:
                try:
                    shodan.enrich_device_data(device)
                except Exception as e:
                    logger.warning(f"Failed to enrich {device.get('ip')}: {e}")
        else:
            click.echo("⚠️  Shodan API key not configured, skipping enrichment")
    
    # Perform security assessment
    assessments = []
    if assess and devices:
        click.echo("🔒 Performing security assessments...")
        assessor = SecurityAssessor()
        for device in devices:
            assessment = assessor.assess_device(device)
            assessments.append(assessment)
        
        # Display risk summary
        risk_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for assessment in assessments:
            risk_counts[assessment["risk_level"]] += 1
        
        click.echo("\n📊 Risk Summary:")
        click.echo(f"  🔴 Critical: {risk_counts['CRITICAL']}")
        click.echo(f"  🟠 High:     {risk_counts['HIGH']}")
        click.echo(f"  🟡 Medium:   {risk_counts['MEDIUM']}")
        click.echo(f"  🟢 Low:      {risk_counts['LOW']}")
    
    # Save to database
    db_url = os.getenv("DATABASE_URL", "sqlite:///data/iot_scanner.db")
    db = Database(db_url)
    
    for device in devices:
        db.add_device(device)
    
    click.echo(f"\n💾 Saved {len(devices)} devices to database")
    
    # Display results
    for i, device in enumerate(devices):
        assessment = assessments[i] if i < len(assessments) else None
        
        click.echo(f"\n📱 Device: {device.get('ip')} ({device.get('hostname', 'Unknown')})")
        click.echo(f"   Type: {device.get('device_type', 'Unknown')}")
        click.echo(f"   Open Ports: {', '.join(str(p['port']) for p in device.get('open_ports', []))}")
        
        if assessment:
            risk_emoji = {
                "CRITICAL": "🔴",
                "HIGH": "🟠",
                "MEDIUM": "🟡",
                "LOW": "🟢"
            }.get(assessment["risk_level"], "⚪")
            click.echo(f"   Risk: {risk_emoji} {assessment['risk_level']} (Score: {assessment['risk_score']})")
    
    if output:
        import json
        results["assessments"] = assessments
        with open(output, 'w') as f:
            json.dump(results, f, indent=2, default=str)
        click.echo(f"\n📄 Full results saved to: {output}")


@cli.command()
@click.option("--format", "-f", type=click.Choice(["text", "json", "html"]), default="text", help="Report format")
@click.option("--output", "-o", type=click.Path(), help="Output file")
@click.option("--assess/--no-assess", default=True, help="Include security assessment")
def report(format, output, assess):
    """Generate comprehensive security assessment report."""
    from database import Database
    from reporting.report_generator import ReportGenerator
    from assessment.security_assessor import SecurityAssessor
    
    click.echo("📊 Generating security report...")
    
    db_url = os.getenv("DATABASE_URL", "sqlite:///data/iot_scanner.db")
    db = Database(db_url)
    
    devices = db.get_all_devices()
    
    if not devices:
        click.echo("⚠️  No devices found in database. Run a scan first.")
        return
    
    # Convert database models to dictionaries
    device_dicts = [
        {
            "ip": d.ip_address,
            "hostname": d.hostname,
            "device_type": d.device_type,
            "open_ports": d.open_ports or [],
            "os_info": d.os_info or {},
            "shodan_data": d.shodan_data or {},
        }
        for d in devices
    ]
    
    # Perform security assessments if requested
    assessments = []
    if assess:
        click.echo("🔒 Performing security assessments...")
        assessor = SecurityAssessor()
        for device in device_dicts:
            assessment = assessor.assess_device(device)
            assessments.append(assessment)
        click.echo(f"✓ Assessed {len(assessments)} devices")
    
    # Generate report
    generator = ReportGenerator()
    
    if format == "text":
        report_content = generator.generate_text_report(
            device_dicts, assessments, output_file=output
        )
        if not output:
            click.echo(report_content)
        else:
            click.echo(f"✓ Text report saved to: {output}")
    
    elif format == "json":
        generator.generate_json_report(
            device_dicts, assessments, output_file=output
        )
        if output:
            click.echo(f"✓ JSON report saved to: {output}")
        else:
            import json
            report_data = generator.generate_json_report(device_dicts, assessments)
            click.echo(json.dumps(report_data, indent=2, default=str))
    
    elif format == "html":
        if not output:
            output = "reports/security_report.html"
            os.makedirs("reports", exist_ok=True)
        
        generator.generate_html_report(
            device_dicts, assessments, output_file=output
        )
        click.echo(f"✓ HTML report saved to: {output}")


@cli.command()
def info():
    """Display scanner configuration and API status."""
    click.echo("\n🔧 IoT Security Scanner Configuration\n")
    
    # Database
    db_url = os.getenv("DATABASE_URL", "sqlite:///data/iot_scanner.db")
    click.echo(f"Database: {db_url}")
    
    # Shodan API
    api_key = os.getenv("SHODAN_API_KEY", "Not configured")
    if api_key != "Not configured":
        try:
            from shodan import ShodanClient
            shodan = ShodanClient(api_key)
            info = shodan.get_api_info()
            click.echo(f"\nShodan API Status:")
            click.echo(f"  Plan: {info.get('plan', 'Unknown')}")
            click.echo(f"  Query Credits: {info.get('query_credits', 0)}")
            click.echo(f"  Scan Credits: {info.get('scan_credits', 0)}")
        except Exception as e:
            click.echo(f"\nShodan API: Error - {str(e)}")
    else:
        click.echo(f"Shodan API: Not configured")


@cli.command()
@click.option("--days", "-d", default=30, help="Remove data older than this many days")
@click.option("--confirm/--no-confirm", default=True, help="Ask for confirmation")
def cleanup(days, confirm):
    """Clean up old scan data from the database."""
    from database import Database
    from datetime import datetime, timedelta
    
    db_url = os.getenv("DATABASE_URL", "sqlite:///data/iot_scanner.db")
    db = Database(db_url)
    
    # Calculate cutoff date
    cutoff_date = datetime.utcnow() - timedelta(days=days)
    
    click.echo(f"\n🧹 Cleanup Operation")
    click.echo(f"   Removing data older than: {cutoff_date.strftime('%Y-%m-%d')}")
    click.echo(f"   ({days} days ago)\n")
    
    # Count devices to be removed
    devices = db.get_all_devices()
    old_devices = [d for d in devices if d.last_seen < cutoff_date]
    
    if not old_devices:
        click.echo("✓ No old devices found. Nothing to clean up.")
        return
    
    click.echo(f"Found {len(old_devices)} devices to remove:")
    for device in old_devices[:10]:  # Show first 10
        click.echo(f"  • {device.ip_address} - Last seen: {device.last_seen}")
    
    if len(old_devices) > 10:
        click.echo(f"  ... and {len(old_devices) - 10} more")
    
    # Confirm deletion
    if confirm:
        if not click.confirm(f"\n⚠️  Are you sure you want to delete {len(old_devices)} devices?"):
            click.echo("Cleanup cancelled.")
            return
    
    # Perform cleanup
    click.echo("\n🗑️  Removing old devices...")
    removed_count = 0
    
    for device in old_devices:
        try:
            db.delete_device(device.id)
            removed_count += 1
        except Exception as e:
            logger.error(f"Failed to delete device {device.ip_address}: {e}")
    
    click.echo(f"\n✓ Cleanup complete. Removed {removed_count} devices.")


@cli.command()
@click.argument("scan_id", type=int, required=False)
def assess(scan_id):
    """Perform security assessment on scanned devices."""
    from database import Database
    from assessment.security_assessor import SecurityAssessor
    
    db_url = os.getenv("DATABASE_URL", "sqlite:///data/iot_scanner.db")
    db = Database(db_url)
    
    # Get devices
    if scan_id:
        click.echo(f"🔒 Assessing devices from scan #{scan_id}...")
        # TODO: Implement get_devices_by_scan
        devices = db.get_all_devices()
    else:
        click.echo("🔒 Assessing all devices...")
        devices = db.get_all_devices()
    
    if not devices:
        click.echo("⚠️  No devices found. Run a scan first.")
        return
    
    # Convert to dictionaries
    device_dicts = [
        {
            "ip": d.ip_address,
            "hostname": d.hostname,
            "device_type": d.device_type,
            "open_ports": d.open_ports or [],
            "os_info": d.os_info or {},
            "shodan_data": d.shodan_data or {},
        }
        for d in devices
    ]
    
    # Perform assessments
    assessor = SecurityAssessor()
    assessments = []
    
    with click.progressbar(device_dicts, label="Assessing devices") as bar:
        for device in bar:
            assessment = assessor.assess_device(device)
            assessments.append(assessment)
    
    # Generate summary
    summary = assessor.generate_summary_report(assessments)
    
    click.echo("\n" + "="*60)
    click.echo("SECURITY ASSESSMENT SUMMARY")
    click.echo("="*60)
    click.echo(f"\nTotal Devices: {summary['total_devices']}")
    
    click.echo("\nRisk Distribution:")
    click.echo(f"  🔴 Critical: {summary['risk_distribution']['CRITICAL']}")
    click.echo(f"  🟠 High:     {summary['risk_distribution']['HIGH']}")
    click.echo(f"  🟡 Medium:   {summary['risk_distribution']['MEDIUM']}")
    click.echo(f"  🟢 Low:      {summary['risk_distribution']['LOW']}")
    
    click.echo("\nCommon Issues:")
    for issue, count in list(summary['common_issues'].items())[:5]:
        click.echo(f"  • {issue}: {count} occurrences")
    
    click.echo(f"\nCompliance:")
    click.echo(f"  ✓ Compliant: {summary['compliance_summary']['compliant']}")
    click.echo(f"  ⚠ Issues:    {summary['compliance_summary']['issues']}")
    
    click.echo("\n" + "="*60)


if __name__ == "__main__":
    cli()

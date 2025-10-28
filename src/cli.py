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
@click.option("--output", "-o", type=click.Path(), help="Output file for results")
def scan(target, type, enrich, output):
    """Scan a network range for IoT devices."""
    from scanner import NetworkScanner
    from database import Database
    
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
    
    # Save to database
    db_url = os.getenv("DATABASE_URL", "sqlite:///data/iot_scanner.db")
    db = Database(db_url)
    
    for device in devices:
        db.add_device(device)
    
    click.echo(f"💾 Saved {len(devices)} devices to database")
    
    # Display results
    for device in devices:
        click.echo(f"\n📱 Device: {device.get('ip')} ({device.get('hostname', 'Unknown')})")
        click.echo(f"   Type: {device.get('device_type', 'Unknown')}")
        click.echo(f"   Open Ports: {', '.join(str(p['port']) for p in device.get('open_ports', []))}")
    
    if output:
        import json
        with open(output, 'w') as f:
            json.dump(results, f, indent=2)
        click.echo(f"\n📄 Full results saved to: {output}")


@cli.command()
@click.option("--format", "-f", type=click.Choice(["text", "json", "pdf"]), default="text", help="Report format")
@click.option("--output", "-o", type=click.Path(), help="Output file")
def report(format, output):
    """Generate security assessment report."""
    from database import Database
    
    click.echo("📊 Generating security report...")
    
    db_url = os.getenv("DATABASE_URL", "sqlite:///data/iot_scanner.db")
    db = Database(db_url)
    
    devices = db.get_all_devices()
    
    if format == "text":
        click.echo(f"\n{'='*60}")
        click.echo("IoT SECURITY ASSESSMENT REPORT")
        click.echo(f"{'='*60}\n")
        click.echo(f"Total Devices: {len(devices)}\n")
        
        for device in devices:
            click.echo(f"IP: {device.ip_address}")
            click.echo(f"Type: {device.device_type or 'Unknown'}")
            click.echo(f"Last Seen: {device.last_seen}")
            click.echo("-" * 40)
    
    elif format == "json":
        import json
        report_data = {
            "total_devices": len(devices),
            "devices": [
                {
                    "ip": d.ip_address,
                    "hostname": d.hostname,
                    "type": d.device_type,
                    "last_seen": str(d.last_seen),
                }
                for d in devices
            ],
        }
        
        if output:
            with open(output, 'w') as f:
                json.dump(report_data, f, indent=2)
            click.echo(f"✓ Report saved to: {output}")
        else:
            click.echo(json.dumps(report_data, indent=2))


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
@click.option("--days", "-d", default=30, help="Days to keep")
def cleanup(days):
    """Clean up old scan data."""
    click.echo(f"🧹 Cleaning up data older than {days} days...")
    click.echo("Feature coming soon!")


if __name__ == "__main__":
    cli()

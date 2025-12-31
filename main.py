import os
import json
import argparse
import logging
import webbrowser
import http.server
import socketserver
import threading
from datetime import datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.logging import RichHandler

from analyzer.engine.models import DeviceState, AnalysisReport
from analyzer.engine.analyzer import AnalysisEngine

# Setup Rich Console
console = Console()

def setup_logging():
    logging.basicConfig(
        level="INFO",
        format="%(message)s",
        datefmt="[%X]",
        handlers=[RichHandler(rich_tracebacks=True)]
    )

def run_demo():
    """Generates an illustrative report for recruiters."""
    console.print(Panel.fit("[bold blue]OT Vulnerability Scanner - Recruitment Demo Mode[/bold blue]", border_style="blue"))
    
    # 1. Define Baseline
    baseline = [
        DeviceState(
            ip="192.168.1.50",
            protocol="Modbus/TCP",
            vendor="Schneider Electric",
            model="Modicon M221",
            metadata={"firmware": "v1.2.0", "logic_hash": "a1b2c3d4"}
        )
    ]
    
    # 2. Define "Current" state with drift and vulnerabilities
    current = DeviceState(
        ip="192.168.1.50",
        protocol="Modbus/TCP",
        vendor="Schneider Electric",
        model="Modicon M221",
        metadata={"firmware": "v1.2.1", "logic_hash": "e5f6g7h8"} # Drifted!
    )
    
    engine = AnalysisEngine(baseline)
    report = engine.analyze_device(current)
    
    # Manually inject a simulated vulnerability for the demo
    from analyzer.engine.models import Vulnerability
    report.vulnerabilities.append(Vulnerability(
        cve_id="CVE-2023-1234",
        description="Buffer overflow in Modbus implementation allowing RCE.",
        cvss_score=9.8,
        affected_version="< v1.2.2"
    ))
    
    display_report(report)
    return report

def launch_dashboard(report_data=None):
    """Launches a local web server to host the dashboard."""
    dashboard_dir = os.path.join(os.path.dirname(__file__), "dashboard")
    data_file = os.path.join(dashboard_dir, "data.json")

    # If we have a single report from demo, wrap it in the expected format
    if report_data:
        data = {"reports": [report_data.model_dump()]}
        with open(data_file, "w") as f:
            json.dump(data, f, indent=4, default=str)

    PORT = 8080
    Handler = http.server.SimpleHTTPRequestHandler
    
    # Change directory to dashboard for the server
    os.chdir(dashboard_dir)

    try:
        with socketserver.TCPServer(("", PORT), Handler) as httpd:
            console.print(f"\n[bold green]Dashboard launched at http://localhost:{PORT}[/bold green]")
            console.print("[dim]Press Ctrl+C to stop the server[/dim]")
            webbrowser.open(f"http://localhost:{PORT}")
            httpd.serve_forever()
    except OSError as e:
        if e.errno == 98 or e.errno == 10048:
            console.print(f"[red]Error: Port {PORT} is already in use.[/red]")
        else:
            raise e

def display_report(report: AnalysisReport):
    """Displays the analysis results in a professional Rich format."""
    console.print(f"\n[bold underline]Analysis Report for {report.device.ip}[/bold underline]")
    
    # Device Info Table
    info_table = Table(title="Device Information", show_header=True, header_style="bold magenta")
    info_table.add_column("Property")
    info_table.add_column("Value")
    info_table.add_row("Vendor", report.device.vendor)
    info_table.add_row("Protocol", report.device.protocol)
    info_table.add_row("Risk Score", f"[bold red]{report.risk_score}/10.0[/bold red]")
    console.print(info_table)

    # Drift Table
    if report.drifts:
        drift_table = Table(title="Detected Configuration Drift", show_header=True, header_style="bold yellow")
        drift_table.add_column("Field")
        drift_table.add_column("Expected")
        drift_table.add_column("Actual")
        drift_table.add_column("Severity")
        for d in report.drifts:
            drift_table.add_row(d.field_name, d.expected_value, d.actual_value, f"[red]{d.severity}[/red]")
        console.print(drift_table)
    else:
        console.print("[green]✓ No configuration drift detected.[/green]")

    # Vulnerability Table
    if report.vulnerabilities:
        vuln_table = Table(title="Vulnerabilities Found", show_header=True, header_style="bold red")
        vuln_table.add_column("ID")
        vuln_table.add_column("Severity")
        vuln_table.add_column("Description")
        for v in report.vulnerabilities:
            vuln_table.add_row(v.cve_id, str(v.cvss_score), v.description)
        console.print(vuln_table)

def main():
    parser = argparse.ArgumentParser(description="OT Vulnerability Scanner & Analyzer")
    parser.add_argument("--demo", action="store_true", help="Run in demonstration mode")
    parser.add_argument("--dashboard", action="store_true", help="Launch interactive web dashboard")
    parser.add_argument("--analyze", type=str, help="Path to scan results JSON file")
    parser.add_argument("--baseline", type=str, help="Path to baseline JSON file")
    
    args = parser.parse_args()
    setup_logging()

    if args.demo:
        report = run_demo()
        if args.dashboard:
            launch_dashboard(report)
    elif args.dashboard:
        launch_dashboard()
    elif args.analyze:
        # Load and analyze logic would go here
        console.print("[yellow]Analyze mode selected. Parsing results...[/yellow]")
    else:
        parser.print_help()

if __name__ == "__main__":
    main()

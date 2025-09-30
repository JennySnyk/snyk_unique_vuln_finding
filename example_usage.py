#!/usr/bin/env python3
"""
Example usage of the Snyk Vulnerability Tracker

This script demonstrates how to use the SnykVulnerabilityTracker class
programmatically for custom integrations.
"""

import os
from snyk_vulnerability_tracker import SnykVulnerabilityTracker
from datetime import datetime, timezone


def example_basic_usage():
    """Basic example of scanning and exporting vulnerabilities"""
    
    # Get API token from environment variable for security
    api_token = os.getenv('SNYK_API_TOKEN')
    if not api_token:
        print("Please set SNYK_API_TOKEN environment variable")
        return
    
    # Initialize tracker
    tracker = SnykVulnerabilityTracker(api_token)
    
    # Scan all organizations (or specify org_id for specific org)
    print("Scanning for vulnerabilities...")
    tracker.scan_all_organizations()
    
    # Export results
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    csv_file = f"vulnerabilities_{timestamp}.csv"
    json_file = f"vulnerabilities_{timestamp}.json"
    
    tracker.export_to_csv(csv_file)
    tracker.export_to_json(json_file)
    
    # Print summary
    stats = tracker.get_summary_stats()
    print(f"\nFound {stats['total_findings']} unique vulnerability findings")
    print(f"Representing {stats['unique_snyk_ids']} distinct Snyk vulnerabilities")


def example_filtered_scan():
    """Example of scanning with filters for high severity vulnerabilities only"""
    
    api_token = os.getenv('SNYK_API_TOKEN')
    if not api_token:
        print("Please set SNYK_API_TOKEN environment variable")
        return
    
    tracker = SnykVulnerabilityTracker(api_token)
    
    # Define filters for high severity, unpatched vulnerabilities
    filters = {
        'severities': ['high', 'critical'],
        'types': ['vuln'],
        'ignored': False,
        'patched': False
    }
    
    print("Scanning for high/critical severity vulnerabilities...")
    tracker.scan_all_organizations(filters)
    
    # Process findings for MTTR analysis
    high_priority_findings = [
        f for f in tracker.findings 
        if f.severity in ['high', 'critical'] and f.fix_available
    ]
    
    print(f"\nHigh priority fixable vulnerabilities: {len(high_priority_findings)}")
    
    # Export only high priority findings
    tracker.findings = high_priority_findings  # Filter the findings list
    tracker.export_to_csv("high_priority_vulnerabilities.csv")


def example_mttr_analysis():
    """Example of analyzing findings for MTTR SLO compliance"""
    
    api_token = os.getenv('SNYK_API_TOKEN')
    if not api_token:
        print("Please set SNYK_API_TOKEN environment variable")
        return
    
    tracker = SnykVulnerabilityTracker(api_token)
    tracker.scan_all_organizations()
    
    # Define SLO thresholds (in days)
    slo_thresholds = {
        'critical': 7,
        'high': 30,
        'medium': 90,
        'low': 180
    }
    
    current_time = datetime.now(timezone.utc)
    slo_breaches = []
    
    for finding in tracker.findings:
        if finding.status == 'open':  # Only check open vulnerabilities
            discovered = datetime.fromisoformat(finding.discovered_timestamp)
            days_open = (current_time - discovered).days
            
            slo_days = slo_thresholds.get(finding.severity, 180)
            
            if days_open > slo_days:
                slo_breaches.append({
                    'unique_id': finding.unique_id,
                    'snyk_id': finding.snyk_id,
                    'severity': finding.severity,
                    'days_open': days_open,
                    'slo_days': slo_days,
                    'days_overdue': days_open - slo_days,
                    'project_name': finding.project_name
                })
    
    print(f"\nSLO Analysis:")
    print(f"Total open vulnerabilities: {len([f for f in tracker.findings if f.status == 'open'])}")
    print(f"SLO breaches: {len(slo_breaches)}")
    
    if slo_breaches:
        print("\nTop 10 most overdue vulnerabilities:")
        slo_breaches.sort(key=lambda x: x['days_overdue'], reverse=True)
        for breach in slo_breaches[:10]:
            print(f"  {breach['unique_id']}: {breach['severity']} severity, "
                  f"{breach['days_overdue']} days overdue ({breach['project_name']})")


def example_ado_integration_prep():
    """Example of preparing data for ADO integration"""
    
    api_token = os.getenv('SNYK_API_TOKEN')
    if not api_token:
        print("Please set SNYK_API_TOKEN environment variable")
        return
    
    tracker = SnykVulnerabilityTracker(api_token)
    tracker.scan_all_organizations()
    
    # Prepare ADO-friendly export with custom fields
    ado_records = []
    
    for finding in tracker.findings:
        # Map to ADO work item fields
        ado_record = {
            'Title': f"[{finding.unique_id}] {finding.title}",
            'Description': finding.description,
            'Priority': finding.severity.title(),
            'Area Path': finding.project_name,
            'Tags': f"vulnerability;snyk;{finding.severity};{finding.package_name}",
            'Custom.VulnerabilityID': finding.unique_id,
            'Custom.SnykID': finding.snyk_id,
            'Custom.PackageName': finding.package_name,
            'Custom.FilePath': finding.file_path,
            'Custom.CVSSScore': finding.cvss_score or '',
            'Custom.FixAvailable': 'Yes' if finding.fix_available else 'No',
            'Custom.DiscoveredDate': finding.discovered_timestamp,
            'Custom.CVEIDs': '; '.join(finding.cve_ids),
            'Custom.Severity': finding.severity,
            'State': 'New' if finding.status == 'open' else 'Closed'
        }
        ado_records.append(ado_record)
    
    # Export ADO-ready CSV
    import csv
    with open('ado_import_ready.csv', 'w', newline='', encoding='utf-8') as csvfile:
        if ado_records:
            fieldnames = list(ado_records[0].keys())
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(ado_records)
    
    print(f"Created ADO import file with {len(ado_records)} records")
    print("File: ado_import_ready.csv")


if __name__ == '__main__':
    print("Snyk Vulnerability Tracker - Example Usage")
    print("=" * 50)
    
    # Run examples (uncomment the ones you want to test)
    
    # example_basic_usage()
    # example_filtered_scan()
    # example_mttr_analysis()
    # example_ado_integration_prep()
    
    print("\nTo run examples, uncomment the desired function calls in this script")
    print("Make sure to set your SNYK_API_TOKEN environment variable first:")
    print("export SNYK_API_TOKEN='your-token-here'")

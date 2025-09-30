# Snyk Vulnerability Tracker

A Python script that generates unique IDs for each Snyk vulnerability finding to enable precise tracking and MTTR SLO monitoring in Azure DevOps (ADO).

## Problem Statement

When using Snyk for vulnerability scanning, the same vulnerability ID can appear multiple times across different files, directories, and dependency paths within a repository. This creates challenges when trying to:

- Track individual vulnerability instances with timestamps
- Monitor MTTR SLO compliance for specific findings
- Search for specific vulnerabilities in large ADO backlogs (1000+ items)
- Distinguish between the same vulnerability in different contexts

## Solution

This script creates a **unique ID for each vulnerability finding** by combining:
- Organization ID
- Project ID  
- Snyk vulnerability ID
- Package name
- File path/dependency chain

Each unique finding gets a `VULN-XXXXXXXXXXXX` identifier that can be used for precise tracking in ADO.

## Key Features

- **Unique ID Generation**: Creates distinct IDs for each vulnerability occurrence
- **Timestamp Tracking**: Records discovery time and last update for MTTR calculations
- **Comprehensive Data Export**: Exports to both CSV and JSON formats
- **ADO Integration Ready**: Structured data format suitable for ADO import
- **Filtering Support**: Filter by severity, status, and other criteria
- **MTTR SLO Monitoring**: Track which vulnerabilities breach SLO definitions

## Installation

1. Clone or download this repository
2. Install dependencies:
```bash
pip install -r requirements.txt
```

## Configuration

1. Get your Snyk API token from [https://app.snyk.io/account](https://app.snyk.io/account)
2. Ensure you have access to the organizations and projects you want to scan

## Usage

### Basic Usage

Scan all accessible organizations and export results:

```bash
python snyk_vulnerability_tracker.py --api-token YOUR_API_TOKEN
```

### Scan Specific Organization

```bash
python snyk_vulnerability_tracker.py --api-token YOUR_API_TOKEN --org-id YOUR_ORG_ID
```

### Filter by Severity

```bash
python snyk_vulnerability_tracker.py --api-token YOUR_API_TOKEN --severity high
```

### Include Ignored/Patched Vulnerabilities

```bash
python snyk_vulnerability_tracker.py --api-token YOUR_API_TOKEN --include-ignored --include-patched
```

### Custom Output Files

```bash
python snyk_vulnerability_tracker.py --api-token YOUR_API_TOKEN --output-csv my_vulns.csv --output-json my_vulns.json
```

## Output Format

The script generates two output files in the `output/` directory:

### CSV Export (`snyk_vulnerabilities.csv`)
Contains all vulnerability findings with columns including:
- `unique_id`: Generated unique identifier (e.g., VULN-A1B2C3D4E5F6)
- `snyk_id`: Original Snyk vulnerability ID
- `project_name`: Name of the scanned project
- `severity`: Vulnerability severity (low, medium, high, critical)
- `discovered_timestamp`: When the vulnerability was found
- `file_path`: Dependency path where vulnerability exists
- `package_name`: Affected package
- `cvss_score`: CVSS score if available
- `fix_available`: Whether a fix is available
- `status`: Current status (open, ignored, patched, fixed)

### JSON Export (`snyk_vulnerabilities.json`)
Structured JSON format with metadata and detailed findings array.

## Unique ID Generation Strategy

The unique ID is generated using SHA-256 hash of:
```
{org_id}:{project_id}:{snyk_id}:{package_name}:{file_path}
```

This ensures that:
- Same vulnerability in different files gets different IDs
- Same vulnerability in different projects gets different IDs
- IDs are deterministic and reproducible
- IDs are short enough for practical use (12 characters + prefix)

## Example Scenario

If Snyk finds vulnerability `SNYK-JS-LODASH-567746` in your repository:

**Traditional Approach**: 1 Snyk ID = 1 vulnerability entry
**This Script's Approach**: 
- `VULN-A1B2C3D4E5F6` for occurrence in `src/utils/helper.js`
- `VULN-B2C3D4E5F6A1` for occurrence in `tests/unit/test.js`  
- `VULN-C3D4E5F6A1B2` for occurrence in `lib/external/vendor.js`

Each gets its own timestamp and can be tracked individually in ADO.

## MTTR SLO Monitoring

Use the `discovered_timestamp` field to calculate:
- Time to remediation for each unique finding
- SLO compliance rates
- Breach identification for escalation

Example calculation:
```python
from datetime import datetime, timezone

# Parse timestamps
discovered = datetime.fromisoformat(finding['discovered_timestamp'])
resolved = datetime.fromisoformat(finding['resolved_timestamp'])  # You'll add this

# Calculate MTTR
mttr_hours = (resolved - discovered).total_seconds() / 3600

# Check SLO (example: 30 days for high severity)
slo_hours = 30 * 24  # 30 days
slo_breached = mttr_hours > slo_hours
```

## ADO Integration

Import the CSV file into Azure DevOps:

1. Create a custom work item type or use existing (Bug, Task, etc.)
2. Map CSV columns to ADO fields:
   - `unique_id` → Custom field "Vulnerability ID"
   - `title` → Title
   - `severity` → Priority/Severity
   - `discovered_timestamp` → Created Date
   - `description` → Description
   - `project_name` → Area Path or custom field

3. Use ADO queries to filter by `unique_id` for precise tracking

## Command Line Options

```
--api-token          Snyk API token (required)
--org-id            Specific organization ID to scan (optional)
--output-csv        Output CSV filename (default: snyk_vulnerabilities.csv)
--output-json       Output JSON filename (default: snyk_vulnerabilities.json)
--severity          Filter by severity: low, medium, high, critical
--include-ignored   Include ignored vulnerabilities
--include-patched   Include patched vulnerabilities
```

## Troubleshooting

### Authentication Issues
- Verify your API token is correct
- Ensure you have access to the organizations/projects
- Check if your Snyk plan supports API access

### No Vulnerabilities Found
- Verify projects have been scanned recently
- Check if filters are too restrictive
- Ensure projects contain dependency files

### Rate Limiting
- The script includes basic error handling
- For large organizations, consider scanning specific org IDs
- Add delays between requests if needed

## Security Considerations

- Store API tokens securely (environment variables, secret management)
- Don't commit API tokens to version control
- Limit API token permissions to read-only if possible
- Regularly rotate API tokens

## Contributing

Feel free to submit issues and enhancement requests!

## License

This project is provided as-is for educational and operational purposes.

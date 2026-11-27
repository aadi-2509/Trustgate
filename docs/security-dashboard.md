# TrustGate Security Command Center

## Overview

A centralized, interactive security dashboard powered
by actual vulnerability records, historical assessments
and security verification evidence.

## Technology Stack

- Python REST API
- SQLite
- HTML5
- CSS3
- JavaScript
- SVG data visualization

## Features

- Centralized security metrics
- Multi-application security inventory
- Risk priority visualization
- Historical vulnerability trends
- Searchable vulnerability explorer
- Application and priority filtering
- Remediation deadlines and SLA tracking
- Kubernetes security verification evidence
- Portfolio assessment reporting
- GitHub Actions integration links

## Launch

```bash
python dashboard/server.py
```

Manually open http://localhost:8501/ in your browser.

## Refresh Security Data

```bash
python scripts/manage_assets.py scan
```

Click Refresh data after the assessment finishes.

## Security Controls

- Read-only database access
- Localhost-only server
- HTTP route allowlisting
- Host header validation
- Content Security Policy
- Clickjacking protection
- Dynamic HTML escaping
- No external frontend dependencies

## Observed Demonstration Results

- 2 registered applications
- 2 assessed applications
- 3 active P3 findings
- 0 overdue findings
- 11 successful Kubernetes security checks

These values represent recorded demonstration results
and will change as new assessments are performed.

## Limitations

The dashboard displays recorded security evidence,
not continuous real-time monitoring.

GitHub workflow status is accessed through external
links rather than a live API integration.

Authentication, multi-user authorization and production
HTTPS are outside the scope of this local demonstration.

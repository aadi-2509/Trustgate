# TrustGate Centralized Asset Management

## Overview

TrustGate supports configuration-driven security
assessment of multiple registered applications.

It reuses existing security scanners, vulnerability
intelligence, risk scoring and persistent monitoring.

## Asset Registry

The centralized asset configuration is stored in:

config/assets.json

Each registered asset defines:

- Unique application name
- Local repository or application path
- Responsible development team
- Business criticality
- Network exposure
- Enabled or disabled state

## Usage

Assess all enabled applications:

```bash
python scripts/manage_assets.py scan
```

Assess an individual application:

```bash
python scripts/manage_assets.py scan --asset order-processing-api
```

View centralized security statistics:

```bash
python scripts/manage_assets.py status
```

## Security Controls

- Asset configuration validation
- Duplicate asset name prevention
- Independent assessment failure handling
- Asset-specific vulnerability tracking
- Persistent monitoring data
- Atomic assessment report generation
- Generated report exclusion from Git

## Reporting

The latest assessment report is stored at:

reports/portfolio/assessment.json

Historical vulnerability information remains
in the existing SQLite monitoring database.

## Limitations

Assets currently represent local application
directories or locally checked-out repositories.

Remote repository discovery and cloning
are not automated.

Assessments execute sequentially.

Business criticality and ownership values
are operator-supplied configuration.

Failed assessments may leave historical data
visible from earlier successful scans.

The assessment report describes the latest batch
or single-asset assessment, not every past run.

An unassessed application is not considered secure.

The current implementation is designed for
a trusted local development environment.

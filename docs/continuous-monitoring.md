# TrustGate Continuous Vulnerability Monitoring

## Overview

TrustGate maintains persistent vulnerability records
and historical security assessments using SQLite.

## Capabilities

- Automated security assessments
- Persistent vulnerability storage
- Asset-level finding isolation
- New and recurring vulnerability detection
- Vulnerability resolution tracking
- Reopened vulnerability detection
- Historical security metrics
- Priority-based remediation deadlines
- Overdue vulnerability identification
- Duplicate assessment prevention
- Scheduled monitoring

## Database

The monitoring database contains three tables:

- assets
- scans
- findings

Database updates are transactional.

## Vulnerability Lifecycle

Findings transition between new, open, resolved
and reopened states.

An absent finding is marked resolved only when
recorded scanner coverage is comparable.

Changed coverage preserves unresolved findings
until comparable evidence becomes available.

Scanner errors prevent lifecycle updates.

## Remediation SLA

| Priority | Deadline |
| --- | --- |
| P1 | 24 hours |
| P2 | 7 days |
| P3 | 30 days |
| P4 | 90 days |

Provisional assessments use the upper risk bound.

Existing remediation deadlines are not extended
by subsequent scans.

Risk escalation may shorten the deadline.

Reopened findings receive a new remediation
deadline while preserving the original first-seen
timestamp.

## Usage

Execute a monitoring assessment:

```bash
trustgate monitor run \
  --asset application \
  --target ./application
```

Import an existing enriched report:

```bash
trustgate monitor ingest \
  --asset application \
  --target reports/risk-report.json
```

View vulnerability status:

```bash
trustgate monitor status --summary
```

View historical assessments:

```bash
trustgate monitor history
```

## Scheduling

The scripts/run_monitoring.sh script supports
recurring local monitoring through cron.

A file lock prevents overlapping executions.

## Security Considerations

- Parameterized database queries
- Transactional updates
- Duplicate scan rejection
- Scanner coverage verification
- Local database storage
- Generated monitoring data excluded from Git

## Limitations

Monitoring reports must originate from trusted
security assessments.

Finding identities depend on scanner fingerprints
and may change after source or package modifications.

Resolution indicates that a finding is no longer
detected under comparable recorded coverage.
It does not guarantee the absence of a vulnerability.

Coverage fingerprints are not proof that every
relevant file or dependency was inspected.

Coverage changes can leave findings awaiting
further comparable evidence or manual review.

The database stores current finding states and
per-scan summary history, not a full event history
of every individual finding.

Local scheduling requires a running host and
scheduler service.

The current database does not provide enterprise
authentication, remote access controls or high
availability.

The centralized security dashboard will consume
this database in a subsequent phase.

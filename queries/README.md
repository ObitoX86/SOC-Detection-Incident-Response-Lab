# KQL query library

[Back to project](../README.md) · [KQL investigation](../investigations/D4-001-kql-authentication-analysis.md)

I ran these queries against Azure Data Explorer's public help cluster, SecurityLogs database, AuthenticationEvents table. This is historical Microsoft practice data, not the Windows SecurityEvent schema or a deployed Sentinel rule. Select each independent query block separately; run the final join as a single block. The original basic filters return all columns, including `password_hash`. I keep those queries unchanged as a record of my tests. For sharing results, use the [projection-only alternative](01-authentication-filtering-safe-output.kql), which omits password hashes. I have not rerun that alternative.

| File | Purpose | Observed result |
|---|---|---|
| [01-authentication-filtering.kql](01-authentication-filtering.kql) | Basic failed-login and host filters | Ten displayed rows per filter |
| [02-projection-and-sorting.kql](02-projection-and-sorting.kql) | Projection, conversion and sorting | Ten displayed rows per query |
| [03-authentication-aggregation.kql](03-authentication-aggregation.kql) | Counts by user and source | 2,177 failures; maxima 22/user and 10/IP |
| [04-password-guessing.kql](04-password-guessing.kql) | Repeated failures per account/source/host/hour | Seven matching groups |
| [05-password-spraying.kql](05-password-spraying.kql) | Distinct targeted users per source/host/hour | Zero matching groups |
| [06-failure-to-success.kql](06-failure-to-success.kql) | Failure-to-success correlation | Ten displayed groups; two matched failures each |

See [my investigation report](../investigations/D4-001-kql-authentication-analysis.md) for exact queries, screenshots, explanations and limitations. The thresholds are educational, not validated production detection rules.

## Azure lab diagnostic queries (Day 5)

I ran these separately against my Sentinel-enabled workspace, not the public practice cluster. [07-azure-activity-ingestion-checks.kql](07-azure-activity-ingestion-checks.kql) contains the ingestion checks. The queries ran but returned no matching records in the tested windows. They are not detection rules. See [my Sentinel case](../investigations/D5-001-sentinel-deployment-and-ingestion.md).

## Reuse notes

- Queries 01–06 use the public `AuthenticationEvents` sample schema; adapt fields and validate thresholds before using them with real telemetry.
- The hourly bins in the guessing and spraying queries can split related events across a boundary. The failure-to-success join can associate a failure with multiple later successes, so the results are hunting leads, not incident counts.
- Azure diagnostic queries are separate from the sample-data exercises. No live SIEM detection rules have been validated.

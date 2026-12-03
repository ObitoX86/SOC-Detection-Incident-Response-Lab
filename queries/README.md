# My tested KQL queries

I ran these queries against Azure Data Explorer's public help cluster, SecurityLogs database, AuthenticationEvents table. This is historical Microsoft practice data, not the Windows SecurityEvent schema or a deployed Sentinel rule. Select each independent query block separately; run the final join as a single block. The original basic filters return password_hash values, so avoid exposing those raw results publicly.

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

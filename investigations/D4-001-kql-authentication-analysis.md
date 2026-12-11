# D4-001 — KQL authentication analysis

[All investigations](README.md) · [Project overview](../README.md) · [Evidence register](../evidence/README.md)

**Status:** Completed.  
**Environment:** Azure Data Explorer public help cluster, SecurityLogs database. I executed queries on Microsoft's historical practice data, not my Windows VM telemetry or live SIEM alerts.

## Findings at a glance

I counted 2,177 failed authentication rows in the practice dataset. Seven groups matched my repeated-failure threshold, no groups matched my multi-account threshold and the correlation query displayed ten failure-to-success groups. I used these results to practise hunting logic, not to establish confirmed attacks. The tested queries are available in the [KQL library](../queries/README.md).

## Step 1 — Environment

```kusto
StormEvents
| take 5
```

I returned five weather sample records to verify the environment. The pipe passes results to the next operator; take caps rows without guaranteeing order. Ordinary queries do not modify the underlying records.

**Five StormEvents rows**

![Five StormEvents rows](../evidence/day-04/D4-01_environment.png)

## Step 2 — Schema and filtering

```kusto
.show tables
```

I found eight tables: AuthenticationEvents, Email, Employees, FileCreationEvents, OutboundBrowsing, PassiveDns, ProcessEvents and InboundBrowsing.

**Eight SecurityLogs tables**

![Eight SecurityLogs tables](../evidence/day-04/D4-02_tables.png)

```kusto
AuthenticationEvents
| take 5
```

I observed Successful Login and Failed Login values.

**Five sample authentication records**

![Five sample authentication records](../evidence/day-04/D4-03_authentication_sample_redacted.png)

```kusto
AuthenticationEvents
| getschema
```

All seven fields are strings: timestamp, hostname, src_ip, user_agent, username, result and password_hash. I inspected the schema rather than assuming Windows EventID or Logon ID fields exist.

**Seven string columns**

![Seven string columns](../evidence/day-04/D4-04_schema.png)

```kusto
AuthenticationEvents
| where result == "Failed Login"
| take 10
```

Where filters rows and == is case-sensitive equality. Ten failed-login records returned.

**Ten failed logins**

![Ten failed logins](../evidence/day-04/D4-05_failed_logins_redacted.png)

```kusto
AuthenticationEvents
| where result == "Failed Login"
    and hostname == "MAIL-SERVER01"
| take 10
```

And requires both conditions. The same ten visible records appeared; this does not establish that every failure targets MAIL-SERVER01.

**Ten failures on MAIL-SERVER01**

![Ten failures on MAIL-SERVER01](../evidence/day-04/D4-06_host_filter_redacted.png)

## Step 3 — Projection, conversion and sorting

```kusto
AuthenticationEvents
| where result == "Failed Login"
| project timestamp, username, src_ip, hostname, result
| take 10
```

Project selects and orders fields. I removed user_agent and password_hash from the output.

**Five projected fields**

![Five projected fields](../evidence/day-04/D4-07_project.png)

```kusto
AuthenticationEvents
| where result == "Failed Login"
| extend EventTime = todatetime(timestamp)
| project EventTime, username, src_ip, hostname, result
| take 10
```

Extend creates a calculated column; todatetime converts strings to datetime. The displayed conversions succeeded.

**Timestamp conversion**

![Timestamp conversion](../evidence/day-04/D4-08_convert_timestamp.png)

```kusto
AuthenticationEvents
| where result == "Failed Login"
| extend EventTime = todatetime(timestamp)
| where isnotnull(EventTime)
| project EventTime, username, src_ip, hostname, result
| sort by EventTime desc
| take 10
```

isnotnull excludes unsuccessful conversions, and desc orders newest first. Sorting before take selects the latest qualifying records, not an arbitrary ten. I observed 88.150.11.111 in failures for two accounts; this is a lead, not proof of attack.

**Ten latest failures**

![Ten latest failures](../evidence/day-04/D4-09_sort.png)

## Step 4 — Aggregation

```kusto
AuthenticationEvents
| where result == "Failed Login"
| summarize FailedAttempts = count()
```

Summarize aggregates rows; count counts them. I found 2,177 failed rows.

**2,177 failed records**

![2,177 failed records](../evidence/day-04/D4-10_total_failures.png)

```kusto
AuthenticationEvents
| where result == "Failed Login"
| summarize FailedAttempts = count() by username
| sort by FailedAttempts desc
| take 10
```

Grouping by account yielded jadenman (22), rocampbell (21), docannon (20), mihanson (18), kebrashear (16), kecasas, mesmith and taturpin (15 each), mastephens (14) and kefountain (13).

**Counts by user**

![Counts by user](../evidence/day-04/D4-11_group_by_user.png)

```kusto
AuthenticationEvents
| where result == "Failed Login"
| summarize FailedAttempts = count() by src_ip
| sort by FailedAttempts desc
| take 10
```

The highest count by IP was 10 (88.150.11.111). Three other IPs had six failures each. These are dataset-wide totals, not evidence of compromise.

**Counts by IP**

![Counts by IP](../evidence/day-04/D4-12_group_by_source.png)

## Step 5 — Threshold-based hunting

### Password guessing analogue — T1110.001

```kusto
AuthenticationEvents
| where result == "Failed Login"
| extend EventTime = todatetime(timestamp)
| where isnotnull(EventTime)
| summarize FailedAttempts = count()
    by username, src_ip, hostname, bin(EventTime, 1h)
| where FailedAttempts >= 3
| sort by FailedAttempts desc
```

I grouped by username, source IP, hostname and fixed hourly window. Bin rounds down to the bucket start. Three failures is an educational threshold, not a production recommendation. Seven groups matched, all targeting MAIL-SERVER01.

| Account | Source IP | Failures |
|---|---|---:|
| magonzales | 143.168.74.70 | 4 |
| stfleming | 199.193.110.78 | 3 |
| anservoss | 192.168.2.132 | 3 |
| baelliott | 192.168.1.154 | 3 |
| eddavis | 192.168.2.209 | 3 |
| damickolick | 192.168.0.172 | 3 |
| labrown | 192.168.2.5 | 3 |

**Seven repeated-failure groups**

![Seven repeated-failure groups](../evidence/day-04/D4-13_password_guessing.png)

### Password spraying analogue — T1110.003

```kusto
AuthenticationEvents
| where result == "Failed Login"
| extend EventTime = todatetime(timestamp)
| where isnotnull(EventTime)
| summarize FailedAttempts = count(),
    TargetedUsers = dcount(username)
    by src_ip, hostname, bin(EventTime, 1h)
| where TargetedUsers >= 3
| sort by TargetedUsers desc
```

dcount estimates distinct usernames, unlike count which counts every row. No source/host/hour group met the three-user threshold. I preserved the empty result. This condition does not establish use of the same password or prove spraying was absent. Fixed bins can miss boundary-spanning events; distributed sources can evade grouping. Neither query has ground-truth validation or measured false-positive rates.

**Zero multi-account groups**

![Zero multi-account groups](../evidence/day-04/D4-14_password_spraying_empty.png)

## Step 6 — Correlation

```kusto
let FailedLogins = AuthenticationEvents
| where result == "Failed Login"
| extend FailureTime = todatetime(timestamp)
| project username, src_ip, hostname, FailureTime;
let SuccessfulLogins = AuthenticationEvents
| where result == "Successful Login"
| extend SuccessTime = todatetime(timestamp)
| project username, src_ip, hostname, SuccessTime;
FailedLogins
| join kind=inner (SuccessfulLogins) on username, src_ip, hostname
| where SuccessTime > FailureTime
    and SuccessTime <= FailureTime + 10m
| summarize FailedAttempts = count(),
    FirstFailure = min(FailureTime),
    LastFailure = max(FailureTime)
    by username, src_ip, hostname, SuccessTime
| sort by FailedAttempts desc
| take 10
```

Let defines named expressions. Inner join matches records on username, src_ip and hostname. The predicate requires a successful login strictly after a failure and within ten minutes; min and max capture the earliest and latest matched failures. I returned ten displayed groups, each with two matching failure records and a later success, all on MAIL-SERVER01.

| Account | Source IP | Matched failures |
|---|---|---:|
| pespain | 168.208.129.148 | 2 |
| chcaron | 192.168.3.209 | 2 |
| rosmallwood | 192.168.2.104 | 2 |
| nemenges | 147.151.124.112 | 2 |
| mamiller | 192.168.1.166 | 2 |
| liholbert | 142.223.144.43 | 2 |
| kymoore | 192.168.1.96 | 2 |
| jakindle | 192.168.2.188 | 2 |
| gaklingensmith | 192.168.1.235 | 2 |
| ramcmillian | 192.168.1.44 | 2 |

**Ten displayed correlation groups**

![Ten displayed correlation groups](../evidence/day-04/D4-15_failure_to_success_join.png)

This is a triage lead, not proof of compromise. A failure may join to multiple successes; duplicate records can inflate matched-pair counts. The query is capped at ten groups, not a total count; tied ordering may vary. No unique session identifier is available, unlike my Day 3 correlation.

## Step 7 — Findings

| Metric | Observed |
|---|---:|
| Failed authentication rows | 2,177 |
| Maximum failures per username | 22 |
| Maximum failures per IP | 10 |
| Repeated-failure groups | 7 |
| Multi-account groups | 0 |
| Failure-to-success groups displayed | 10 |

I tested KQL queries, not attacks or deployed SIEM rules. Sample usernames and IPs are not identified as actual attackers. No live detection, production accuracy or compromise has been verified. Public screenshots are resized and colour-quantised, with account headers and password hash values obscured where applicable. Original screenshots remain separate.

## Reference questions and answers

| Question | Reference answer |
|---|---|
| Where vs take? | Filter by condition vs cap rows. |
| .show tables vs getschema? | List tables vs inspect columns/types. |
| And vs or? | Both conditions vs at least one. |
| Project vs extend? | Select columns vs add calculated columns. |
| Why convert timestamps? | Temporal comparisons, sorting and time windows. |
| Why sort before take? | Select latest qualifying rows rather than arbitrary rows. |
| Summarize vs project? | Aggregate records vs choose individual columns. |
| Count vs dcount? | Count rows vs estimate distinct values. |
| Why use time bins? | Separate concentrated activity from long-term totals. |
| Does zero matches prove no attacks? | No; thresholds and data coverage limit results. |
| Why join on multiple keys? | Reduce unrelated correlations. |
| Why require success after failure? | Preserve event chronology. |
| Does correlation prove compromise? | No; benign mistakes can produce the same pattern. |

These are study references, not a record of answers I submitted.

**Outcome:** Day 4 complete; Day 5 is next: planned Wazuh deployment and Windows agent integration.

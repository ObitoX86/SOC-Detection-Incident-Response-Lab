# My lab roadmap

1. **Day 1 — Complete:** SOC concepts; events vs alerts vs incidents; architecture; genuine read-only host log triage.
2. **Day 2 — Complete:** Isolated Windows 11 VM in VMware; baseline snapshot; logon/process auditing; built-in Sysmon; benign Notepad process telemetry; time-zone/clock correction.
3. **Day 3 — Complete:** Three real 4625 failures, two examined 4624 successes across separate sessions, two real Sysmon Event 1 processes; correlated the second session by Logon ID, documented empty query and unverified cmd.exe, and published evidence. 4688 was visible in the list but not correlated to test processes.
4. **Day 4 — Complete:** KQL filtering, projection, conversion, aggregation, seven repeated-failure groups, zero multi-account groups and ten displayed failure-to-success groups on Microsoft practice data; tested queries and evidence published.
5. **Day 5 — Conditional:** Sentinel investigation and detection validation if live access and cost safeguards are suitable. Otherwise, label exercises design-only.
6. **Day 6 — Planned:** Incident report, MITRE ATT&CK mapping where evidence supports it, limitations, repository presentation.

I mark a lesson complete once I have finished the work. I keep planned exercises and verified results separate.

# Correlation: credential access chain across one host

File: `rules/correlation_credential_access_chain.yml`
Type: temporal, group by host, 30 minute window
Level: critical

## What it correlates and why

Three events, each individually explainable, that together describe one intrusion sequence
on one host:

1. A user application reaches a destination port it has no business reaching. Content is
   arriving, or something is talking to the outside.
2. A signed Windows binary retrieves or decodes remote content. Something was staged and is
   being run without a payload on disk.
3. A process opens `lsass.exe` with a memory read or write mask. The credential store is
   being touched.

None of the three is worth waking someone at night. A browser on port 8080 is a proxy. A
`certutil` invocation is a certificate operation. A backup product reading process memory is
Tuesday. The combination inside half an hour on the same host has no benign explanation that
survives thirty seconds of thought, which is the bar for a critical page.

The window is thirty minutes because that is roughly the pace of a hand driven intrusion:
download, execute, dump, all within the first few minutes of a session. A one hour window
starts joining unrelated admin work. Ten minutes is too tight once a proxy hop and a queue
delay are in the path.

The grouping is by `Computer` because that is the only entity all three rules reliably carry.
It is a deliberate limitation, discussed below.

## When it should fire

- All three constituent rules match on the same host inside the window, from the same
  session or from a session that cannot be shown to be a different user.
- Two of the three match and the third matches on an adjacent host for the same account
  inside the same window, which the cross host variant below covers.
- The chain is present on a server or a domain controller. Escalate immediately; a
  credential access chain on an identity server is the worst case in this rule set.
- The chain is present on a host that also shows a new service or scheduled task in the same
  window, which suggests the intrusion is already establishing persistence.

## When it should not fire

These are the conditions to encode as suppressions before the rule goes live, not after the
first noisy week.

- **A sanctioned test.** Red team, penetration test or a purple team exercise inside its
  agreed window and scope. Suppress by account and host list, tagged with the engagement
  identifier, and require the engagement record to exist before the tag is applied. Do not
  suppress by host range, because the attacker will be inside the range.
- **Incident response activity.** A responder deliberately reproducing credential access on
  a test host while a download runs on the same machine. The responder should tag the host at
  the start of the activity; if they forget, this fires and the case is closed as benign in
  one minute.
- **Product installation.** An endpoint product installed by an administrator who is also
  downloading the installer on the same host. This is the one case where the chain is real
  but the intent is not. It is rare and it is cheap to close, so it is not worth a
  suppression rule; a note in the runbook is enough.
- **Duplicate collection.** The same event arriving from two collectors, or a replay after a
  forwarder restart, can produce three "events" from one. The correlation must deduplicate on
  the underlying event id before counting, or a single LSASS alert with a duplicate will
  inflate the count. The constituent rules already have distinct ids, so the count is on
  distinct rule ids, not on event count, which removes most of this.
- **Clock skew.** If the hosts are not on a common time source, a thirty minute window can
  join events that are hours apart in reality, or miss a real chain. Require NTP on the
  estate and record the measured offset per host in the alert. Do not widen the window to
  compensate for bad time.
- **Multi-session hosts.** On RDS or VDI, several users share one `Computer` value, so a
  chain can be assembled from three different users' unrelated activity. This is the main
  false positive this design will produce. Two mitigations: add the user to the grouping
  where the rules carry it, and raise the severity only when all three events share a user
  or when one of the events is a write mask access. Rule 01 carries no user field by default,
  so a strict user grouping needs `SourceUser` added to the rule on Sysmon 13 and later.

## Ordering

The rule uses `temporal`, which requires the three events inside the window but not in a
particular order. `temporal_ordered` would be closer to the story, since content usually
arrives before it is executed and before credentials are touched. It is not used because the
order is not reliable in practice: log ingestion order differs from event time, and in a real
intrusion the credential access can precede the download, for example when the dump is taken
first and the payload is fetched afterwards. The alert text states the observed order so the
analyst sees it without trusting it.

## Cross host variant

A second correlation, not included as a rule file because it needs an entity that the three
rules do not share, is worth building in the pipeline: the same account triggering two or
more of the constituent rules on two or more distinct hosts inside two hours. That is lateral
movement rather than a single host chain. Two conditions matter before it is enabled. The
account must not be a service account or a management account, which legitimately touch many
hosts, and the hosts must be distinct after normalisation, or a host with two names will
satisfy the "two hosts" condition by itself.

## Implementation notes

- The Splunk rendering that pySigma produces from this rule is a `multisearch` over the three
  constituent queries, an `eval` that stamps each event with the rule id, a `bin _time span=30m`
  and a `stats dc(event_type)` grouped by `_time` and `Computer`. That works, but `bin` aligns
  to fixed thirty minute buckets, so a chain that straddles a bucket boundary (events at 10:29
  and 10:31) is missed. If boundary misses matter, replace the `bin` with a sliding window
  using `streamstats` over a thirty minute range, at roughly four times the search cost.
- Entity resolution matters more than the window. Normalise `Computer` to a single case and to
  the short name before grouping, and join a host alias lookup for hosts that report both a
  short name and an FQDN. Without this, the same host produces two entities and the chain
  never assembles.
- The correlation state store must survive restarts. An in-memory window that resets on
  deploy will miss the chain that spans the restart.
- Volume: on a mid-size estate with tuned constituent rules, expect a handful of critical
  cases per month from this rule. If it produces more than one a day, the constituent rules
  are not tuned yet; fix those rather than adding suppressions here.

## Response

A critical case from this rule opens a ticket and pages the on-call analyst. It does not
isolate the host automatically. Automatic isolation on a three event correlation is too easy
to trigger with legitimate administrative work, and an isolation that turns out to be wrong
costs more than ten minutes of analyst time. Isolation stays a human decision, taken with the
host owner, and the response write-up under `incident-response/` describes the first fifteen
minutes.

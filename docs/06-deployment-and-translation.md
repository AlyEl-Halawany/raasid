# Deployment and translation notes

How the four rules get from this repository into a working pipeline, what the pipeline has to
supply for them to be worth running, and the two places where the generated queries need a
manual correction.

## Pipeline stages

1. **Collect.** Sysmon on every Windows host that matters, with a configuration that includes
   the events listed below. Windows Security 4688 on servers without Sysmon.
2. **Normalise.** Map vendor field names onto a common schema. The rules are written against
   the Sysmon field names (`Image`, `CommandLine`, `TargetImage`, `GrantedAccess`,
   `CallTrace`, `DestinationIp`, `DestinationPort`, `Initiated`, `Computer`). A pipeline that
   renames any of these has to be reflected in a Sigma processing pipeline file, not in the
   rule body.
3. **Enrich.** Add asset criticality, user role, destination ASN and reputation, DNS answer
   for the destination, and command line prevalence. Without this stage the rules fire but the
   analyst cannot triage, and tuning becomes guesswork.
4. **Correlate.** The temporal rule over the three detections, plus the cross host variant if
   it is built.
5. **Route.** High and critical to the ticket queue and the on-call rotation. Medium to the
   daily review queue. Nothing from this set goes straight to email.
6. **Feed back.** Disposition every alert. The tuning loop in each document depends on knowing
   which branch produced the volume, which means the alert payload has to carry the rule id
   and the matched branch.

## Sysmon configuration requirements

| Requirement | Why | What breaks without it |
| --- | --- | --- |
| Event 10 enabled with `CallTrace` | The whole LSASS rule, including the dump module branch | Rule fires on masks only, loses a third of its coverage |
| No `ProcessAccess` include or exclude list that removes `lsass.exe` | Common configurations filter system process access to reduce volume | Rule silently matches nothing |
| Event 3 with `Initiated` and no destination port filter | The egress rule | Rule matches nothing, or matches every connection with a null field |
| Event 1 with full command line, no truncation | The LOLBin rule | Rule degrades to image name only and becomes unusable |
| Event 11 for `.dmp`, `.dll`, `.ps1`, `.hta` in user-writable paths | The compensating detection named in the LSASS document | Dump based credential theft has no second signal |
| Event 22 for DNS queries | The enrichment join for destination names | The egress rule cannot be enriched, only suppressed |
| Event 6 for driver loads | The BYOVD gap named in the residual risk | No coverage of the technique that bypasses event 10 |

The most common deployment failure is not the rule, it is the configuration. A copied Sysmon
config that excludes `svchost.exe` process access or that limits event 3 to a port list will
make these rules look clean and quiet, which reads as working and is not.

## Enrichment the rules depend on

- **Asset criticality.** A credential access alert on a domain controller is a different
  severity from the same alert on a lab workstation. The rules cannot know this.
- **Identity.** Whether the account is a domain administrator, a service account, or a
  standard user. Service accounts touch many hosts and will otherwise dominate the cross host
  correlation.
- **Destination intelligence.** ASN, hosting versus residential, geo, first seen in the estate,
  and a reputation lookup. This is what turns the medium egress alert into something an
  analyst can prioritise.
- **DNS join.** The destination IP from event 3 joined to the last DNS answer from event 22 for
  the same host within sixty seconds. This is the cheapest way to give a port based rule a
  domain, and it is the difference between "connected to 203.0.113.9 on 4444" and "connected
  to a two day old domain on 4444".
- **Prevalence.** How many hosts ran this exact command line in the last thirty days. A
  lookup table refreshed nightly is enough. This one enrichment does more for the LOLBin rule
  than any exclusion list.

## Backend translation

pySigma parses all four files and converts the set. Two corrections are needed before the
generated queries go into production.

**CIDR matching.** The Sigma `|cidr` modifier is specified but the current Splunk backend
renders it as a plain equality, which produces `DestinationIp="10.0.0.0/8"` and matches
nothing. Replace each term with `cidrmatch()`:

```
NOT (cidrmatch("10.0.0.0/8", DestinationIp)
  OR cidrmatch("172.16.0.0/12", DestinationIp)
  OR cidrmatch("192.168.0.0/16", DestinationIp)
  OR cidrmatch("127.0.0.0/8", DestinationIp)
  OR cidrmatch("169.254.0.0/16", DestinationIp))
```

**Correlation bucketing.** The generated correlation query ends with `bin _time span=30m` and
`stats dc(event_type) as event_type_count by _time Computer`, then filters for three distinct
rule ids. Fixed buckets mean a chain that straddles a boundary is missed: events at 10:29 and
10:31 land in different buckets and never correlate. If that matters, use a sliding window:

```
| sort 0 _time
| streamstats time_window=30m dc(event_type) as n by Computer
| where n >= 3
```

That costs more per search but removes the boundary gap. Pick one and write it down; mixing
the two in one environment produces cases that cannot be reproduced.

**Expression flattening.** The three detection rules are written so each branch carries its own
target condition, because a backend that flattens `A and (B or C)` into `A B OR C` will
evaluate the `C` branch against every event in the index. The generated Splunk for the LSASS
rule is correct for exactly this reason. If the rules are later edited to share a common
target selection, re-check the generated query before deploying.

## Rule lifecycle

| Stage | What happens | Exit criteria |
| --- | --- | --- |
| Development | Rule written, unit cases added, validated locally | Parses, unit corpus passes, reviewer sign-off |
| Shadow | Deployed with alerting off, volume recorded per branch | Two weeks of data, volume within an order of magnitude of the estimate in the document |
| Tuning | Exclusions added with owner and expiry, severity modifiers applied | False positive rate under one per day per rule |
| Enforce | Alerting on, routed to the queue | Analyst dispositions recorded |
| Review | Quarterly, or after any major platform change | Exclusions re-justified, binary lists refreshed, baseline rebuilt |

A rule that cannot get out of shadow after four weeks is a rule that should be redesigned, not
suppressed. That is the decision most teams get wrong: the suppression list grows, the rule
stays, and nobody remembers what it was for.

## Ownership

Every rule needs a named owner who is accountable for its volume and its precision, and a
review date. Rules without an owner accumulate exclusions until they are noise, and then they
get deleted in a cleanup and the coverage gap is discovered during an incident.

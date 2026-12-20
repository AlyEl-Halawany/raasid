# What the sample would settle

A representative sample or schema was not available, so the rules
are written against the documented Sysmon schema. This is the list of things a real sample
would confirm, correct, or overturn. Each one changes something concrete.

## Schema and collection

1. **Whether event 10 is collected at all.** If the estate runs Sysmon with a configuration
   that filters process access, the LSASS rule is decoration. The sample answers this in one
   look. If event 10 is absent, the rule has to be rebuilt on Security 4656 with the
   `SeDebugPrivilege` and handle audit settings, which is a much weaker signal.
2. **Whether `CallTrace` is populated.** The dump module branch depends on it. A sample from
   an older Sysmon build, or from a configuration that omits it, would remove that branch and
   with it the native dump coverage.
3. **The exact format of `GrantedAccess`.** Upper case, lower case, zero padded or not, and
   whether the backend matches it as a string or as a number. This is the single most likely
   cause of a rule that parses, deploys, and never fires.
4. **Whether event 3 records `Initiated` as a string or a boolean**, and whether IPv6
   destinations appear. Both change the egress rule's behaviour.
5. **Whether 4688 on servers carries the command line.** If command line auditing is off, the
   LOLBin rule needs Sysmon event 1 on every server, and the deployment plan changes.
6. **Field truncation limits.** Some collectors cut `CommandLine` at 1024 or 2048 characters.
   A sample would show whether the patterns near the end of a long command line survive.

## Volume and baseline

7. **The real false positive volume of the read branch of the LSASS rule.** The estimates in
   the document are from experience on comparable estates; the actual number depends on which
   endpoint products are installed and how often they scan. The sample, or a week of shadow
   mode, replaces the estimate with a number and decides whether the read branch stays at high.
8. **Which ports the estate actually uses.** The allowlist of 80, 443, 8080, 8443, 53, 3478
   and 5349 is a reasonable default and is certainly incomplete for a specific network. One
   hour of event 3 from a sample of hosts would produce the real list.
9. **Whether browsers are proxied.** If every browser connection terminates at a proxy, the
   egress rule only ever sees the proxy address, and the rule has to move to the proxy logs to
   be useful. The sample decides whether the rule belongs on the endpoint at all.
10. **The prevalence distribution for command lines.** The tuning approach depends on knowing
    what "seen on twenty hosts" looks like in this estate. A sample of event 1 from a few
    hundred hosts would let the threshold be set with evidence rather than judgement.

## Correlation and time

11. **Whether hosts report a short name, an FQDN, or both.** This decides whether the
    correlation needs an alias lookup before it can group reliably.
12. **Clock offset between sources.** If the sample shows hosts minutes apart, the thirty
    minute window is unsafe and the time source has to be fixed before the correlation is
    enabled, not after.
13. **Whether RDS or VDI hosts are in scope.** If they are, host-only grouping produces false
    chains and the user field becomes mandatory, which changes rule 01.

## What the sample cannot settle

Intent. Whether a `procdump` run was an administrator with a ticket or an attacker with a
shell is not in any log. The rules surface the activity with enough context to make the
question cheap to answer, and the answer comes from the ticket system, the change calendar and
the host owner, not from the telemetry.

## What I would ask for

In order of value: one day of Sysmon events 1, 3, 10 and 22 from fifty hosts of mixed role,
the deployed Sysmon configuration file, and one week of alert volume from any existing
detections on the same data. The first two settle the schema questions, the third settles the
tuning thresholds. Everything else in these documents can be adjusted in an afternoon once
those three exist.

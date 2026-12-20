# raasid

Detection rules and incident response playbooks for a Windows estate.

The rules cover the two steps an intrusion needs before it can move: reading credentials out of
LSASS, and pulling a second stage onto the host through a signed binary that is already there.
The third rule watches the egress that follows, and the correlation rule folds three
individually unremarkable events on one host into a single case worth waking someone for. Each
rule ships with the write-up that says where it fires wrongly, how to tune it, and what it
misses. The incident response folder is the other half: what to do in the first thirty minutes
once one of these fires for real.

## Layout

```
rules/              four Sigma rules: three detections and one correlation
docs/               one write-up per rule, plus testing, deployment and scope notes
tests/              a recorded event corpus and the runner that evaluates the rules against it
tools/              validate.py, structural validation and a text lint
incident-response/  the response write-up and the first thirty minutes of the timeline
```

## Running the checks

Both scripts need Python 3 and PyYAML.

```
pip install pyyaml
python3 tools/validate.py
python3 tests/run_tests.py
```

`validate.py` parses every rule, checks the required keys, checks that each condition only
references selections that exist, checks that the correlation rule references rule ids that are
present in the set, checks the timespan format, and lints the markdown for em dashes and
trailing whitespace.

```
rules loaded: 4
  correlation_credential_access_chain.yml       correlation  critical
  lolbin_remote_retrieval.yml                   detection    high
  proc_access_lsass_memory.yml                  detection    high
  user_app_uncommon_egress.yml                  detection    medium

PASS: all structural checks and text lint passed
```

`run_tests.py` evaluates each rule's detection block against twenty two recorded events, one
positive and one negative case per branch, and prints one line per case:

```
PASS  lsass_write_mask_renamed     proc_access_lsass_memory.yml    expected match    got match
PASS  lsass_defender_scan          proc_access_lsass_memory.yml    expected no_match got no_match
...
all 22 cases passed
```

Both exit non-zero on failure, so either can sit in CI as it stands.

## Rules

| File | Telemetry | Level | ATT&CK |
| --- | --- | --- | --- |
| `proc_access_lsass_memory.yml` | Sysmon 10 | high | T1003.001 |
| `user_app_uncommon_egress.yml` | Sysmon 3 | medium | T1071.001, T1105 |
| `lolbin_remote_retrieval.yml` | Sysmon 1 | high | T1218, T1105, T1140 |
| `correlation_credential_access_chain.yml` | the three above, 30 minute window | critical | T1003.001, T1218 |

The LSASS rule keys on the granted access mask rather than on a process name, so a renamed
dumper still fires. The living off the land rule keys on the combination of binary and argument
pattern, because either half alone produces unusable volume. The correlation rule is a temporal
rule over the three: a lower severity event from each rule on the same host inside thirty
minutes is one case.

## What the rules assume

- Sysmon event 10 is collected with `CallTrace` and is not filtered by a `ProcessAccess` include
  or exclude list in the deployed configuration.
- Sysmon event 3 records `Initiated`, `DestinationIp`, `DestinationPort` and `Protocol`.
- Sysmon event 1 records the full `CommandLine`.
- On servers without Sysmon, event 4688 has command line auditing enabled through policy.
- Host names are normalised to a single case before correlation.

## Documentation

| File | What it covers |
| --- | --- |
| `docs/01-lsass-credential-access.md` | rule 01: the access mask, false positives, tuning, evasion, what the analyst gets |
| `docs/02-user-app-egress.md` | rule 02: which destinations are unusual, and the volume problem |
| `docs/03-lolbin-abuse.md` | rule 03: the binary and argument pairs, and why both halves are needed |
| `docs/04-correlation.md` | the correlation rule, the window, and the three events it joins |
| `docs/05-testing-and-residual-risk.md` | how the rules were tested and what is still uncovered |
| `docs/06-deployment-and-translation.md` | getting the rules into a pipeline, with the manual corrections a backend needs |
| `docs/07-what-the-sample-would-settle.md` | what a real telemetry sample would confirm or overturn |

## Incident response

`incident-response/incident-response.md` works the case a planted cloud key opens: a decoy used
from a foreign address, the same address then authenticating to an internal service with a
legitimate credential, and a new administrative account created. It takes positions on
containment order, the next thirty minutes, revoke against monitor, and evidence handling, and
says what would change each one. `incident-response/timeline.md` is the first thirty minutes as
ticket rows, with the header fields, the open questions and a decision log.

## License

MIT. See [LICENSE](LICENSE).

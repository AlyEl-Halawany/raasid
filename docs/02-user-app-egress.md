# Rule 02: user application egress to a non-standard destination port

File: `rules/user_app_uncommon_egress.yml`
Source: Sysmon event 3, network connection
Level: medium
ATT&CK: T1071.001, T1105

## What it detects

An office suite, PDF reader or browser process opening an outbound connection to a
destination port outside the small set those applications use in normal operation. The
allowlist is 80, 443, 8080, 8443, 53, 3478 and 5349. Loopback, link local and RFC1918
destinations are excluded.

The rule is port and destination based because Sysmon event 3 has no hostname. The event
gives an IP, a port, a protocol and the process, and nothing else. Any rule that reasons
about domains has to join the DNS query event or the proxy log, which is a pipeline step
rather than a rule condition. `docs/06-deployment-and-translation.md` describes the join.

What the rule catches in practice: a document macro or a loader beaconing to a command and
control server on 4444, 8081, 1337 or 9001, a reverse shell from a document process, a
browser extension or a compromised page delivering a payload over an unusual port, and a
living off the land download over a port the estate does not normally use. What it does
not catch is command and control over 443, which is the common case, and that gap is the
honest limitation of a port based rule.

## Expected false positives and the primary noise sources

| Source | Why it fires | Expected volume | How to tell it apart |
| --- | --- | --- | --- |
| Corporate proxy or TLS inspection on a non-standard port | The estate proxies browser traffic on 3128, 8888 or 9090 | Highest source, sustained | Destination is the proxy address, every browser on every host fires, destination ASN is internal or the known proxy |
| WebRTC media relays | Browsers allocate UDP relay ports outside 3478 and 5349 | Bursts during video calls, high on meeting-heavy hosts | Protocol is UDP, destination is a TURN provider, connection lifetime matches a call |
| Browser auto-update and extension telemetry | Some updaters use ports outside the list | Low, steady | Destination is a known vendor update network, signed browser binary, happens on a schedule |
| Office and Adobe update or telemetry endpoints behind a local proxy policy | The product is configured to a non-standard port | Low | Vendor domain in the proxy log, regular interval |
| Print, scan and document management add-ins | Reader or browser launches a local scanner service | Occasional | Destination is a printer or an internal document system, usually caught by the CIDR filter unless it resolves to a public address |
| Captive portal and pre-authentication traffic | Hotel or guest network interception | Occasional, laptop off the corporate network | Destination is a private or link local address in most cases, already filtered |
| Development and debugging | A developer points a browser at a local service through a tunnel | Occasional on engineering hosts | Loopback and tunnel endpoints, user is in the engineering group |

## What the analyst needs when the alert fires

1. Destination IP resolved to an ASN and a hosting type. A consumer VPS provider is a very
   different signal from a residential ISP or a known CDN.
2. Whether the process resolved a name in the previous 60 seconds (Sysmon event 22) and
   what that name was. A connection to a raw IP with no preceding DNS query is a strong
   indicator.
3. Domain age and reputation where a name exists. Newly registered domains, dynamic DNS
   providers and paste or file sharing sites carry most of the weight.
4. Proxy or firewall record for the same flow: URL category, SNI, bytes out, connection
   duration, and JA3 or JA4 if available. Sysmon event 3 carries no byte count, so without
   this the analyst cannot tell a beacon from a page load.
5. Process detail: full path, signer, parent process, command line, and whether the parent
   was a document. `WINWORD.EXE` making a network connection is normal; `WINWORD.EXE`
   spawning a child that then connects is not.
6. Whether the destination is first seen in the estate, and how many hosts have contacted
   it in the last 30 days. A destination seen on 800 hosts is infrastructure, a destination
   seen on one host is a lead.
7. User and host context: role, whether the host is a standard build, whether the user is
   travelling, whether the connection repeats at a regular interval.

## Tuning after the first production period

The rule is designed to be tuned into a first-seen rule rather than switched off.

- Baseline for two weeks and build a lookup of `(Image, DestinationPort, ASN)` tuples seen
  per week. Alert only on tuples that are new. This removes the proxy and WebRTC noise
  permanently without an exclusion list that grows forever.
- Suppress browser UDP media explicitly: protocol UDP, destination port above 49152, image
  in the browser set. Keep TCP in scope, because most tooling uses TCP.
- Move the port allowlist into a per-environment lookup. Every estate has one or two
  internal ports that this rule will otherwise flag on day one.
- Add severity modifiers in the enrichment stage rather than in the rule: raw IP destination
  plus 40, domain registered in the last 30 days plus 40, hosting ASN plus 20, known CDN
  minus 20, first seen in the estate plus 20. The rule stays one rule; the score carries the
  context.
- Add a beacon heuristic downstream: more than ten connections to the same destination at a
  regular interval with a small and consistent byte count. That is a correlation job, not a
  Sigma condition.
- Re-baseline quarterly. Browsers add ports with new features and the baseline drifts.

## Evasion and compensation

Realistic evasion: run command and control over 443 to a cloud provider or through a CDN,
so the destination is a mainstream IP on a mainstream port and this rule never sees it.
Domain fronting, or simply hosting the implant behind a legitimate CDN, achieves this with
no custom tooling.

Compensating detection: TLS inspection with SNI and JA3 or JA4 logging, so the same flow is
visible by certificate and by client fingerprint even when the port is ordinary. Pair it
with DNS logging and a new-domain score, and with an egress policy that restricts browsers
to an allowlist of categories at the proxy. The compensating control that costs the least
is the proxy allowlist: a browser that can only reach approved categories removes most of
the destination space the attacker needs.

A second evasion specific to this rule: use the port the estate already allows. If the proxy
listens on 8080, beacon on 8080. Compensation is proxy authentication logs, which record
the user, the URL and the byte count regardless of port.

## Deployment notes for this rule

- `Initiated` is a string in the Sysmon JSON event and a boolean in the XML event. Check how
  the pipeline maps it; a mismatch produces a rule that never matches.
- `DestinationIp` for IPv6 traffic is a global address in most cases and is not covered by
  the CIDR exclusions, which only remove loopback, link local and unique local ranges.
  Decide whether IPv6 egress is in scope before deployment.
- The CIDR modifier is part of the Sigma specification but not every backend renders it.
  The Splunk backend in current pySigma emits a plain equality, which is wrong; the
  corrected query uses `cidrmatch()`. The exact replacement is in the translation notes.
- On hosts behind a proxy, `DestinationIp` is the proxy, so the rule only sees proxy egress.
  Either accept that the proxy logs carry the real destination, or exclude the proxy address
  and rely on proxy analytics for browser traffic.

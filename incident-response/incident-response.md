# Incident response: honeytoken use, credential reuse, privilege creation

## The sequence, and what each step proves

| Observation | What it establishes | What it does not establish |
| --- | --- | --- |
| A planted cloud access key is used from a foreign IP | The attacker can read a secret from wherever the decoy was planted, and knows what it is | That they have any other access. A decoy is designed to be found, so this step alone is a detection, not a foothold |
| The same source IP authenticates successfully to an internal service with a legitimate credential | They hold a working identity, and they obtained it independently of the decoy | How they obtained it: phishing, a shared secret, a leaked configuration, or an insider |
| A new administrative account is created | They can mint identity. Their access no longer depends on any single credential you might revoke | Whether the account was created through the cloud control plane with the decoy identity, through the internal service with the legitimate credential, or by an insider. The audit record answers this and it is the first thing to read |

The important thing about the sequence is the direction of travel. Each step makes the
attacker less dependent on the previous one. Any response that addresses only one step leaves
the others intact.

## 1. Immediate containment priority

**Position: the newly created administrative account comes first. Then the legitimate
credential's sessions. Then the exposure of the internal service. The source IP is fourth.**

The reasoning is that each step in the sequence reduces the value of blocking the step before
it. Blocking the foreign IP does nothing to an attacker who already holds a working credential
and can create accounts, because they can change egress in a minute. The admin account is the
only artifact in the sequence that is entirely within your control to remove, is bounded in
what it can reach if you act before it is used, and persists for the attacker after everything
else is dealt with. Every minute it exists is a minute in which it can be added to a group,
attached to a policy, used to create an access key, or used to turn off the logging you are
relying on.

Concretely, in this order:

1. **Disable the new administrative account. Do not delete it.** Deletion destroys the audit
   trail that links the account to its creator. Disabling it preserves the record and stops
   the access.
2. **Revoke its tokens, refresh tokens, session cookies and any access keys it holds.** A
   disabled account with a live token is still an account.
3. **Enumerate everything it created or touched in the window since creation:** other accounts,
   access keys, role assignments, group memberships, service principals, policy attachments,
   logging or retention changes, and any resource it modified. The window starts at the
   creation event, not at the first alert.
4. **Revoke the legitimate credential's sessions, then rotate the secret.** Capture the session
   identifiers, the token metadata and the request identifiers before revocation, because
   those are the records that tell you what the session did. A password reset that leaves a
   refresh token alive is cosmetic.
5. **Establish whether the internal service is reachable from the internet.** This is the
   question that changes the shape of the incident. If it is, the service is the entry path
   and needs to be taken off the internet or moved behind the identity provider. If it is not,
   then the "foreign IP" is a proxy, VPN exit or NAT for someone with internal access, the
   label is misleading, and the hunt turns inward. Answer it before blocking anything, because
   the answer decides what you are looking for.
6. **Block the source IP at the perimeter.** Do it, log it, and do not count it as
   containment. It costs nothing and it is expected. It also does not survive a proxy rotation,
   so it is a speed bump, not a control.

**What not to do in the first hour.** Do not delete the honeytoken: it is now a tripwire and
it should stay live and watched. Do not authenticate as the honeytoken identity to check it
works, which creates a second authentication from a new source and tells the attacker their
key is being watched. Do not reset the password before capturing session state. Do not reboot
or rebuild the host that could have read the decoy until memory is captured. Do not assume the
foreign IP belongs to the attacker: residential proxy services and commercial VPNs put
ordinary users behind addresses that geolocate to another country, and one of your own staff
on a hotel VPN looks exactly like this.

**What would change the ordering.** If the source IP resolves to a known corporate egress, a
sanctioned VPN, or an approved vendor or build runner, the honeytoken use is probably an
insider or a compromised internal host, and the priority becomes the internal host and the
person, not the external block. That check should happen in the first ten minutes, because it
is the one fact that redirects the whole response.

## 2. Data to collect in the next 30 minutes

Organised by the question each collection answers, because a list of sources without questions
becomes a wish list that nobody finishes.

| Question | Source | Fields that matter |
| --- | --- | --- |
| Who is the source, really? | Threat intel, ASN lookup, reverse DNS, prior sightings in the estate | Hosting versus residential, VPN or proxy provider, first time seen, whether other tenants of that address have hit us |
| Is the IP inside or outside? | VPN, proxy, ZTNA and firewall logs, plus the NAT table | Which user or device mapped to that address at that time, even briefly |
| What did the decoy key do? | Cloud control plane audit log for that identity, from key creation to now | Every API call including failures, the client string, the request identifiers, whether it enumerated identity or policy |
| Who created the admin account? | Control plane audit log, filtered to the create event | Actor identity, actor session, source IP, request identifier, and every subsequent event with the same actor |
| What else did that actor do? | Same log, same actor, wider window | Policy attachments, key creation, logging changes, resource deletions |
| What did the legitimate credential's session do? | Identity provider sign-in log and the internal service's own authentication log | Session identifier, MFA result, device identifier, conditional access outcome, actions taken after the sign-in |
| How was the credential exposed? | Search of mail, chat, wiki, tickets and repositories for the credential identifier; DLP history; repository history including deleted branches | Whether it was ever in a document, a screenshot, a chat message, a CI variable, or a commit |
| Who could read the decoy? | Access policy on wherever it was planted, plus that store's access logs | Whether the store was public, whether the read came from inside the estate, which principal read it |
| Were other decoys touched? | The decoy inventory, all of it | Whether this is one token or a sweep, which changes the scope from an incident to a campaign |
| Is the host compromised? | EDR process trees and command lines on hosts that can read the decoy and on the service host | Credential access attempts, new services or scheduled tasks, outbound connections, the process that read the file |
| Did the attacker move? | Flow logs for the source IP and for the service host, estate wide | Other services contacted, successful authentications, volume |
| Is time trustworthy? | NTP status of every source above | Offset per source, because the ordering of the three events is the case |

The deliverable at 30 minutes is not the answer to all of this. It is a written scope
statement: what has been checked, what has not, what is pending, and who owns each open item.
That document is what stops the next hour becoming a repeat of this one.

## 3. Revoke or monitor the legitimate credential

**Position: revoke. Sessions first, then the secret. Keep monitoring, but not by leaving the
credential valid.**

The test I apply is four questions, and all four have to pass before monitoring is defensible:

1. Is use confirmed or only suspected? Here it is confirmed. A successful authentication is
   not an inference.
2. Is the blast radius fully understood and already contained? Here it is not, because the
   third event shows the attacker can create privilege, which means the reachable set is
   growing.
3. Do you have session level visibility, meaning you can see what the attacker does next
   inside the session, not just that a session exists? Usually not, and without it monitoring
   is just watching a door with no camera behind it.
4. Is there a named owner who accepts the risk, with an end time? In a live incident at this
   stage, no.

Monitoring is the right call when use is suspected and unconfirmed, when the credential is a
decoy you control, or when a deliberate deception operation is running with the blast radius
contained by policy and an agreed end date. None of those is this.

What monitoring would buy is attribution and a map of the next moves. What it costs is that
every minute the credential is valid, the attacker can use it from an address you have not
seen, and their traffic is indistinguishable from legitimate traffic unless the baseline is
perfect. With an administrative credential, or one that reaches anything sensitive, that trade
is wrong. The asymmetry is the whole argument: revocation costs you some visibility and some
attribution, monitoring costs you control of an identity you already know is compromised.

The middle path gets most of the value of both. Revoke the credential, then:

- Plant a replacement canary of the same type in the same location, so a return to the same
  hiding place is detected.
- Keep the disabled admin account as a tripwire and alert on any attempt to re-enable it,
  reset its password, or add it to a group.
- Keep the original honeytoken live and monitored.
- Preserve the session identifiers from the revoked session so the traffic can still be hunted
  retrospectively.

**Evidence that would change my mind, specifically:**

- The authentication came from a known corporate egress, a sanctioned VPN, an approved vendor
  or a build runner, and the admin account creation matches an approved change with a named
  approver. Then this is a process failure, not an intrusion, and the response changes to
  access review.
- Revocation would break a service that cannot tolerate it inside a defined window, and the
  compensating controls are verified working (the service isolated from everything except its
  known clients, session recording on, alerting on every action). Then a staged revocation
  with the business owner accepting the risk in writing, with an end time, is defensible.
- Revocation would destroy the only copy of evidence, for example when the credential is the
  only path to logs that are about to expire. Even then the answer is export first, then
  revoke, not leave it valid indefinitely.
- A deception operation is already running against this identity with full session recording,
  a contained blast radius and an owner who has accepted the risk. That is the one case where
  monitoring wins, and it is a plan with an end date, not a default.

**Order of operations for the revocation**, because getting this wrong loses evidence: capture
session and token metadata, revoke refresh tokens, revoke sessions, rotate the secret, verify
the old secret now fails, then check for material the attacker could have derived while
holding it, including API keys stored beside it, SSH keys, tokens in environment variables,
and browser sessions on any host the credential could reach.

## 4. Evidence preservation over weeks and months

The property that matters is not that the evidence exists. It is that a reviewer a year from
now can establish that what they are looking at is what was collected, unaltered, and complete
for the scope that was claimed.

**Capture order.** Volatile first, and capture before containment where containment destroys
state. Memory of the hosts that could read the decoy and of the service host, then running
processes and network state, then disk images or targeted collections, then log exports. A
reboot at this point costs the memory and the running configuration.

**Immutability.** Write once storage with retention that cannot be shortened: object lock in
compliance mode, or immutable blob storage with a legal hold. A separate account or
subscription that responders cannot write to or delete from. Retention set beyond the longest
plausible investigation, and beyond the retention of the source systems, because identity logs
are often thirty days and the case may run longer than that.

**Integrity at capture.** A SHA-256 manifest per artifact, recorded with the collector's
identity, the tool and version, the host clock offset, and the UTC time of capture. Sign the
manifest. Record the collection method so a later reviewer can repeat it.

**Integrity over time.** Seal each case at collection and again at close with a hash root over
the evidence leaves, and store the root outside the evidence store. If a subset of records is
later altered in the database, the root no longer matches and the alteration is detectable
even though the individual records look plausible. That is the property that makes sealed
evidence worth having: it detects tampering with part of the set, not just with the whole of
it. Re-verify before any export, handover or testimony, and keep the verification script and
its version alongside the evidence.

**Completeness.** Export the raw records, the query that produced them and the time range.
An export without the query cannot be re-verified, and a query without the raw records cannot
be re-run. Keep both, and keep the original unparsed exports so an independent reviewer can
parse them without your tooling.

**Chain of custody.** One ticket entry per transfer: who, when, which artifact, which hash,
where it went, and why. A rule that nobody handles evidence without an entry. Access limited
to the case owner and legal, with access logged.

**Gaps.** State explicitly what was not collected and why: a host that was off, a log source
that does not exist, a retention window already expired. A documented gap is a limitation. An
undocumented gap, discovered later, reads as concealment.

**What destroys evidence, in practice.** Rebooting before memory capture. Deleting the admin
account before reading the create event. Resetting the password before capturing session
state. Letting identity logs expire while the case is open. Screenshotting a log instead of
exporting it. Storing exports on a share that anyone in the team can edit. Re-using the
compromised credential to collect evidence, which adds attacker-visible activity to the record
you are trying to preserve.

## What cannot be answered without the log excerpts

- Which identity created the admin account, and through which plane. That single field decides
  whether this is credential theft plus privilege escalation, or an insider, or a control
  plane compromise.
- Whether the honeytoken use and the internal authentication came from the same session or
  from two different tool sets on the same address.
- Whether MFA was satisfied, bypassed, or not required for the internal service.
- The exact ordering of the three events, which depends on clock offsets that are not yet
  known.
- Whether the new account has already been used. The timeline below stops at creation because
  anything after it depends on records that were not supplied.

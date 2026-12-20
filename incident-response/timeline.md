# Incident timeline, first 30 minutes

Ticket: INC-0000 (placeholder, to be replaced with the ticket identifier on creation)
Classification: suspected intrusion, credential compromise, privilege creation
Severity at open: high, raised to critical at T+6
Status at this snapshot: containment in progress, scoping incomplete
Case owner: on-call analyst, security operations

## On the timestamps

The log excerpts and the high level timeline were not supplied, so the times below are
offsets from the first alert, not wall clock. Each row carries the evidence reference that
will supply the absolute time when the excerpts are attached. Converting this to a formal
ticket is a mechanical step: replace each `T+n` with the UTC timestamp of the underlying
record, keep the offsets as a second column, and re-sort if the offsets and the absolute times
disagree. If they disagree, the absolute times win and the offsets are recomputed, because
ingestion delay is more common than a wrong clock.

## Timeline

| # | Offset | Event | Evidence reference | Action taken | Owner |
| --- | --- | --- | --- | --- | --- |
| 1 | T+0 | Monitoring fires on use of a planted cloud access key. The request originates from an external address that has not been seen in the estate before | Decoy alert record, request identifier, source address | Ticket opened automatically, severity high, on-call paged | Monitoring |
| 2 | T+2 | On-call acknowledges and opens the incident channel. No action taken on the decoy identity | Ticket comment | Acknowledgement recorded | On-call analyst |
| 3 | T+4 | Triage confirms the key is a decoy with no legitimate owner and no legitimate use path. Source address resolves to a hosting provider, not a corporate egress | Decoy inventory entry, ASN lookup | Severity held at high pending scope | On-call analyst |
| 4 | T+6 | The same source address is found authenticating successfully to an internal service with a legitimate credential, shortly after the decoy use | Internal service authentication log, session identifier, identity provider sign-in log | Severity raised to critical. Incident channel escalated to the incident lead and the service owner | On-call analyst |
| 5 | T+8 | Estate wide search for the source address across flow, VPN and proxy logs, twenty four hours back | Flow logs, VPN and proxy logs, search query text recorded | Search submitted. Result pending at this snapshot | Network analyst |
| 6 | T+10 | A new administrative account is observed in the environment | Control plane audit log, create event, request identifier | Creation confirmed. Creator identity and source address requested from the audit export | Cloud analyst |
| 7 | T+12 | Containment decision recorded: disable the new account and revoke its tokens before any other action. Do not delete. Capture the create event and the creator identity first | This ticket | Decision logged with rationale | Incident lead |
| 8 | T+15 | Session and token metadata captured for the legitimate credential, before revocation, so the session can be reconstructed later | Identity provider export, session identifiers | Export stored in the case folder, hash recorded | On-call analyst |
| 9 | T+17 | New administrative account disabled. Tokens and access keys revoked. Account retained for the audit trail | Control plane change record, before and after state | Contained | Cloud analyst |
| 10 | T+19 | Enumeration of everything the new account created or modified since creation begins: further accounts, keys, role assignments, group changes, logging changes | Control plane audit log filtered to the actor and the window | Enumeration in progress. One additional key found, revocation pending confirmation of ownership | Cloud analyst |
| 11 | T+22 | Legitimate credential sessions and refresh tokens revoked. Secret rotation scheduled with the service owner, with a rollback path recorded | Identity provider export, rotation ticket | Sessions revoked | Service owner |
| 12 | T+25 | Memory capture started on the service host and on hosts with read access to the decoy location, before any reboot | Collection record, tool version, host clock offset | Capture running. Hosts placed on a no-reboot hold | Forensics |
| 13 | T+28 | First evidence seal: manifest of collected artifacts with SHA-256 per artifact, uploaded to immutable storage, root hash recorded in the ticket | Evidence manifest, storage object identifiers | Sealed | Forensics |
| 14 | T+30 | Scope statement written: what has been checked, what has not, what is pending, and who owns each open item. Next update at T+60 | This ticket, scope section | Published to the incident channel | Incident lead |

## Ticket header fields

| Field | Value at this snapshot |
| --- | --- |
| Detection source | Decoy usage alert, correlated with service authentication and a control plane create event |
| Affected identities | The decoy cloud identity, the legitimate service credential, the new administrative account |
| Affected assets | The internal service, its host, the identity provider, the cloud account holding the decoy |
| Attacker infrastructure | One external address so far, hosting provider, no prior sightings |
| Current containment | New account disabled and its tokens revoked, legitimate credential sessions revoked, source address blocked at the perimeter |
| Evidence status | Memory capture running, first seal complete, log exports pending |
| Business impact | Not yet established. Depends on what the new account did and what the internal service exposes |
| Next update | T+60 |

## Open questions carried in the ticket

1. Which identity created the new administrative account, and through which plane. This
   decides whether the incident is credential theft plus escalation, or an insider, or a
   control plane compromise.
2. Whether the internal service is reachable from the internet. If it is, it is the entry
   path and the fix is architectural. If it is not, the source address is a proxy for someone
   with internal access and the hunt moves inside.
3. Whether the new account was used between creation and disabling. The window is known; the
   records are not yet read.
4. How the legitimate credential was obtained. Until this is answered, every other place that
   credential exists is a candidate for the same exposure.
5. Whether any other decoy was touched. The inventory check is queued.

## Decisions taken, with reasons

| Decision | Reason | Reversible |
| --- | --- | --- |
| Disable the new account rather than delete it | Deletion destroys the link between creator and created. Disabling stops the access and keeps the record | Yes |
| Revoke the legitimate credential's sessions rather than monitor them | Use is confirmed, the blast radius is not contained, and there is no session level visibility to justify watching | No, and that is intentional |
| Keep the original decoy live | It is a tripwire. Removing it tells the attacker the environment is watched and loses the signal if they return | Yes |
| Block the source address last | It is low durability and it must not be allowed to look like containment. Blocking early also risks losing the ability to see what else the address touched | Yes |
| No reboot on any host in scope | Memory is the only place the running state exists, and it is gone after a restart | No |

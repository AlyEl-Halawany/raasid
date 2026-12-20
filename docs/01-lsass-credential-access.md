# Rule 01: LSASS memory access by granted access mask

File: `rules/proc_access_lsass_memory.yml`
Source: Sysmon event 10, process access
Level: high
ATT&CK: T1003.001, T1003

## What it detects

A process opening a handle to `lsass.exe` with an access mask that allows reading or
writing process memory, or duplicating a handle. Sysmon event 10 comes from a kernel
callback registered by the driver, so it is reported for every open that the filter
driver sees, including opens by processes that never call a documented Windows API.

The rule has three branches.

| Branch | Masks | What the mask means |
| --- | --- | --- |
| write | 0x1038, 0x1438, 0x1439, 0x143A, 0x1F0FFF, 0x1F1FFF, 0x1F2FFF, 0x1F3FFF, 0x1FFFFF | Read plus write, and in most of these read plus write plus thread creation. `PROCESS_VM_WRITE` on lsass is memory patching, hook removal or injection. No administrative workflow needs it. |
| dump module | `CallTrace` contains `dbgcore.dll` or `dbghelp.dll` | The caller is inside the minidump write path. This catches `MiniDumpWriteDump` callers whose mask varies by implementation. |
| read | 0x1010, 0x1410, 0x0810, 0x40 | Read only, or handle duplication. 0x1010 is query limited information plus `PROCESS_VM_READ`, the minimum a dumper needs. 0x40 is `PROCESS_DUP_HANDLE`, used to steal an existing handle rather than open one with read rights. |

## Why access rights and not a list of tools

A binary name list is defeated four ways, all of them cheap: rename the executable,
recompile with a different name, load the code into a signed Microsoft binary, or run
entirely in memory. What the attacker cannot avoid is the access request. To read the
credential material out of the process, the process has to be opened with `PROCESS_VM_READ`,
and to patch it, with `PROCESS_VM_WRITE`. The rights are the invariant, the file name is
not. This is also why the rule catches a custom loader that has no public name and no
signature, which no name list can do.

The filter is deliberately narrow. Only signed security products installed under their own
program directory are excluded, and only for read-only masks. `svchost.exe`, `wmiprvse.exe`
and `taskhostw.exe` are not excluded even though they are common false positive sources,
because they are also the most attractive masquerade targets and an exclusion on those
names is an exclusion on the technique.

## Expected false positives and the primary noise sources

| Source | Why it fires | Expected volume | How to tell it apart |
| --- | --- | --- | --- |
| Endpoint protection and EDR sensors | Memory scanning and behaviour inspection open lsass with read rights | Highest single source. Tens per day on a large estate, bursts after a signature update | Signed binary, path under Program Files, parent is the product service, mask is read only |
| Windows Error Reporting | `WerFault.exe` dumps lsass after an lsass fault | Rare, in bursts | Correlates with an lsass crash or a bugcheck in the same minute |
| Administrative dump tools | procdump, Process Explorer, Process Hacker, Task Manager "create dump file" | Occasional, usually during an incident or a support case | Interactive admin session, tool in a user profile or a tools share, `.dmp` written to a profile temp directory, change ticket |
| Backup and monitoring products | Some read process memory to enumerate sessions | Regular, often on a schedule | Same source, same minute, every day |
| VDI and application virtualisation | Session enumeration across a shared host | Regular on VDI pools | Known product path, fires on every host in the pool at once |
| Smart card and SSO middleware | Reads session information from lsass | Low | Signed vendor binary, present on every host with the product |

The write branch should produce almost nothing. Treat any write branch hit as a page, not a
queue item.

## What the analyst needs when the alert fires

1. Source image with full path and signer. A path under `AppData`, `Temp`, `ProgramData` or
   a user profile is a strong negative signal. Check the signature publisher, not just
   whether it is signed.
2. Parent chain. The immediate parent and its parent. A dumper launched by `winword.exe` or
   by `outlook.exe` is a different situation from one launched by an interactive shell.
3. Account and session type. Interactive, RDP, or a service account running as SYSTEM with
   no interactive logon nearby.
4. The exact mask, and whether `CallTrace` names a known module. A trace that ends in
   `UNKNOWN` or in a module outside `System32` suggests injected code.
5. Host role and data sensitivity. A domain controller or a jump host changes the response
   from investigation to containment.
6. Whether LSASS protection is enabled on that host. With `RunAsPPL` and Credential Guard
   in force, a successful open with read rights is itself an anomaly worth escalating,
   because it means the protection is off or the caller is PPL signed.
7. Any `.dmp` write by the same process within five minutes, and any network connection
   from that process afterwards.
8. Whether the same source image hash appears on other hosts in the last 24 hours.

## Tuning after the first production period

Run the rule in alert-only mode for two weeks and aggregate by
`(SourceImage, GrantedAccess, CallTrace)`. In practice the long tail collapses to a handful
of tuples that account for most of the volume.

- Exclude by tuple, never by image alone. Excluding `MsMpEng.exe` outright also blinds the
  rule to a process that has been renamed to `MsMpEng.exe` in a writable directory.
- Verify the signer and the install path before any exclusion is added. A publisher check
  against the vendor's expected certificate, plus a path under Program Files, is the
  minimum. Store exclusions in a lookup with an owner and an expiry date rather than
  editing the rule body, so the next reviewer can see why each one exists.
- If read branch volume stays unmanageable, demote it to low and keep the write and dump
  branches at high. Do not delete the read branch: it is the branch that catches the
  minimum-privilege dumpers.
- Re-baseline after any endpoint product upgrade. Products change their access masks
  between versions and an exclusion tuned to one version can stop matching or start
  over-matching.
- Expire every exclusion after 90 days and require re-justification. Exclusions are the
  main way this rule will quietly rot.

## Evasion and compensation

Realistic evasion: use a signed Microsoft binary to perform the dump, so the source image
is one the estate already trusts, or duplicate a handle from a process that already holds
one so the granted access on the new open is `0x40` rather than a read mask. Both keep the
process name clean and both are available without any custom tooling.

Compensating detection: alert on `.dmp` file creation in user-writable directories
(Sysmon event 11) and on the specific command line shapes that drive native dump paths,
such as `rundll32` with `comsvcs.dll` and `MiniDump`. Correlate the dump write with the
process access on the same host in the same ten minutes.

A second evasion worth naming because it defeats this rule entirely: kernel level
credential theft through a vulnerable signed driver. The open never happens in user mode,
so event 10 never fires. Compensating controls are driver load monitoring (Sysmon event 6),
the Microsoft vulnerable driver blocklist with HVCI enabled, and WDAC on the driver path.

## Deployment notes for this rule

- Event 10 must be enabled in the Sysmon configuration and must not be filtered by a
  `ProcessAccess` include or exclude list. Several widely copied configurations exclude
  access by `svchost.exe` and by system processes, which removes a large part of what this
  rule is for.
- `CallTrace` requires Sysmon 10.0 or later. Without it the dump branch never matches and
  the rule silently loses a third of its coverage.
- `GrantedAccess` is logged as a hex string. Most backends match Sigma strings case
  insensitively, but check the specific pipeline: a backend that is case sensitive will
  miss `0x1fffff` written in lower case.
- `SourceUser` and `TargetUser` are present from Sysmon 13. If the estate is on an older
  build, the user context has to come from the logon events instead.

# Rule 03: living off the land binary retrieving or decoding remote content

File: `rules/lolbin_remote_retrieval.yml`
Source: Sysmon event 1, process creation (or Security 4688 with command line auditing)
Level: high
ATT&CK: T1218, T1105, T1140

## What it detects

A signed Microsoft binary that ships with Windows, invoked with arguments that indicate
retrieval of remote content or decoding of encoded content. The rule has three branches:
a fetch binary with a URL, transfer or scriptlet argument; a fetch binary with a decode or
in-memory execution argument; and a script host with a URL.

Both halves are required. A list of binary names alone fires on every legitimate `certutil`
certificate operation and every `rundll32` control panel invocation. A list of argument
patterns alone fires on every command line that happens to contain a URL, including browser
launches and installers. The intersection is where the signal is.

## Argument patterns and what they mean

| Pattern | Binary it matters for | Technique |
| --- | --- | --- |
| `-urlcache`, `-split`, a URL on the command line | certutil | Download of a payload or a secondary stage to disk |
| `/transfer` with a URL | bitsadmin | Background download that survives logoff |
| `/i:http`, `/i:https` with `scrobj.dll` | regsvr32 | Scriptlet execution without touching disk |
| `javascript:`, `vbscript:` | mshta | Inline script execution, often with a remote payload |
| `-decode`, `-decodehex` | certutil | Decoding a base64 or hex payload that arrived by another channel |
| `-encodedcommand`, `-enc` | powershell, pwsh | Base64 encoded command, used to hide the command line from casual review |
| `DownloadString`, `DownloadFile`, `Net.WebClient`, `Invoke-WebRequest` | powershell, wmic, msbuild, installutil | In-memory download cradle |
| `FromBase64String` | powershell, msbuild, installutil | Decode in memory |

`wmic`, `msbuild` and `installutil` are in the list because each can execute arbitrary code
from a file the attacker supplies, and each is signed and present by default. `msbuild` with
an inline task definition is the classic example: no compiler, no scripting host, and the
parent is a build tool that most allowlists permit.

## Expected false positives and the primary noise sources

| Source | Why it fires | Expected volume | How to tell it apart |
| --- | --- | --- | --- |
| Software distribution | Configuration Manager and Intune stage installers in a cache directory and run them | High on managed estates | Parent is the management service, path contains the cache directory, the same command line appears on hundreds of hosts |
| Logon and startup scripts | `wscript` or `cscript` running a script from SYSVOL or NETLOGON that calls a URL | Moderate | Filtered by path in the rule; still review once, because this is also a real persistence location |
| Remote management tools | RMM products run `powershell -enc` with a generated payload | Moderate to high | Parent is a signed RMM service, the same encoded blob repeats across hosts |
| Certificate operations | `certutil` against an internal CA or an OCSP endpoint | Low | No `-urlcache`, no output file in a temp directory, destination is the internal CA |
| Build servers | `msbuild` and `installutil` against a checked out repository | High on build hosts | Host role is build, parent is a build service, working directory is a repository |
| Installers registering components | `rundll32` or `regsvr32` from a temporary directory | Moderate | Parent is an installer, the binary path is in the same directory as the installer, files are signed |
| `curl.exe` in administrative scripts | Windows ships curl since build 17063 | Low | Interactive admin session, destination is an internal API or a vendor endpoint |
| Administrative PowerShell calling a URL | An administrator runs `Invoke-WebRequest` against an internal API, a package feed or a vendor endpoint | Moderate on admin and engineering hosts, this is the largest source on the fetch branch once management tools are excluded | Interactive session, destination is internal or a documented endpoint, no file dropped, the same user runs the same call repeatedly |

## What the analyst needs when the alert fires

1. The full command line, verbatim. Without command line auditing on 4688 or Sysmon event 1,
   this rule cannot run at all; check that first on any host where it is silent.
2. The parent chain and the parent command line. Office, browser or mail client as a parent
   turns a medium alert into an incident.
3. The image path, signer and file hash. The binary should be Microsoft signed and in
   `System32`. A copy in `Temp` is a renamed binary and a different case entirely.
4. The URL or host from the command line, extracted and enriched: domain age, reputation,
   whether it resolves, whether it is a raw IP, whether the path looks like a payload.
5. File writes by the same process within two minutes: a dropped `.dll`, `.js`, `.hta`,
   `.ps1` or `.exe` in a user-writable directory.
6. Network connections by the same process or its children within two minutes.
7. Prevalence: how many hosts ran this exact command line in the last 30 days. One host is a
   lead, two hundred hosts is a management tool.
8. Whether the user is an administrator, whether the session is interactive, and whether the
   host is a server or a workstation.

## Tuning after the first production period

- Prevalence first. If a command line appears on more than twenty hosts in thirty days with
  a signed management parent, it is a management tool. Suppress with an owner and an expiry
  date, not permanently.
- Keep three patterns at high with no suppression at all: `mshta` with `javascript:` or
  `vbscript:`, `regsvr32` with `/i:http`, and `certutil` with `-urlcache`. Legitimate use of
  these is close to zero in a normal estate, and they are cheap to investigate.
- Demote the script host branch to low on workstations if logon scripts are heavy, and keep
  it high on servers where they are rare.
- Add environment staging paths that are missing from the rule (management caches, patch
  caches) as exclusions only after confirming the parent process and the signer.
- Track volume per branch, not per rule. One noisy branch hides the others; split the
  metrics so tuning decisions are made on the right branch.
- If the fetch branch is dominated by administrative PowerShell, split it rather than
  suppressing it: keep `mshta`, `regsvr32` with `/i:http` and `certutil` with `-urlcache` at
  high, and move PowerShell with a URL to medium with prevalence suppression. The techniques
  that matter most have almost no legitimate use and should not inherit the noise of the one
  that does.
- Re-check the binary list twice a year against the current LOLBAS project list. New signed
  binaries are added by Windows updates.

## Evasion and compensation

Realistic evasion: copy the binary to a new name, or use a signed binary that is not on the
list. Copying `certutil.exe` to `svcupdate.exe` defeats the image match while keeping the
same arguments. Using `finger.exe`, `ssh.exe`, `wsl.exe`, `msdt.exe` or `certoc.exe` avoids
the list entirely; all are signed, all are present, and all can retrieve content.

Compensating detection: a rule that does not depend on the image at all. Alert when any
process whose command line contains an external URL is a child of an office suite, a mail
client or a browser, or writes an executable or script file to a user-writable directory
within two minutes of starting. That rule has more false positives on developer hosts but it
survives renaming, and it is the one that will still be standing after the binary list is
stale.

Compensating control: application control. WDAC or AppLocker rules that block execution from
user-writable directories and block unsigned binaries remove the whole class, including the
binaries nobody has listed yet. That is the control with the best return here, and it does
not depend on detection at all.

## Deployment notes for this rule

- On servers without Sysmon, 4688 needs the "include command line in process creation
  events" policy enabled, which is off by default on older builds. Without it the rule
  degrades to image name only and the false positive rate becomes unusable.
- Command lines are truncated by some collectors. Check the maximum field length before
  relying on a pattern near the end of a long command line.
- `CommandLine` matching is substring based, so `http://` also matches a URL inside a quoted
  argument of a legitimate installer. That is intended; the analyst context above is what
  separates the cases.
- `ParentImage` and `ParentCommandLine` are in the output fields for triage. If the pipeline
  drops them, the alert is much harder to work and the tuning will drift towards suppressions.

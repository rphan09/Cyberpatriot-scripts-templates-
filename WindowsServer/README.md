# CyberPatriot Windows SERVER Hardening Script

`Server-Hardening.ps1` is a stand-alone script for **Windows Server 2016 / 2019 / 2022 / 2025** competition images. It lives in its own folder and does **not** use or change the Windows client script in the repository root (`Run-Hardening.ps1`, `modules\`, `config\`).

- Settings that are scored on **both** client and server images (password policy, audit policy, user rights, users, firewall, services, Defender, updates, security options) are included here with **server-safe** values.
- Settings that are **server-only** are added: roles and features, IIS, FTP, DNS, DHCP, Active Directory, domain controller Group Policy, SMB share permissions, print server, IE Enhanced Security Configuration, Best Practices Analyzer, and server-specific backdoor checks.
- Anything that can **delete** something or **lose points** either asks first, is report-only, or is off by default. Every such item is listed in [What can be deleted or lost](#what-can-be-deleted-or-lost).

> **Rule #1: answer every forensic question before you run this script.** It can remove users, shares, printers, the contents of the hosts file and Defender exclusions, and it disables tasks and firewall rules. Those can be the evidence a forensic question asks about.

---

## Contents

1. [Files](#files)
2. [Competition-day procedure (step by step)](#competition-day-procedure-step-by-step)
3. [Filling in server-config.json](#filling-in-server-configjson)
4. [Command reference](#command-reference)
5. [What each step does](#what-each-step-does)
6. [What can be deleted or lost](#what-can-be-deleted-or-lost)
7. [Client script vs. server script](#client-script-vs-server-script)
8. [Output folder](#output-folder)
9. [Undoing a change](#undoing-a-change)
10. [Troubleshooting](#troubleshooting)
11. [Manual work the script leaves to you](#manual-work-the-script-leaves-to-you)
12. [Sources](#sources)

---

## Files

| File | Purpose |
|---|---|
| `Server-Hardening.ps1` | The script. All logic is in this one file. |
| `server-config.json` | What you fill in from the competition README (users, admins, critical services, shares), plus options. |
| `Start-ServerHardening.bat` | Double-click launcher. Checks for admin, unblocks the files, bypasses the execution policy for this run only. |
| `README.md` | This file. |

---

## Competition-day procedure (step by step)

Do these in order. Times are a guide for a 4–6 hour round.

### 0. Before the round (practice images)
Run the whole procedure at least once on a practice Server image (with a snapshot) so you know what the output looks like and how long it takes (about 5–15 minutes, longer on a domain controller with many users).

### 1. Read the README and the scoring report (first 10 minutes)
Write down:
- **Authorized administrators** and **authorized users** (exact usernames).
- **Critical services / required roles** — for example *"this server is the company's domain controller and DNS server"*, *"the web site must stay up"*, *"FTP must be available to employees"*, *"Remote Desktop is used by admins"*.
- Required **shares**, **groups**, **software**, and anything the README says must *not* be changed.
- Whether the server is a **domain controller** (Server Manager shows *AD DS*; `dsa.msc` opens).

### 2. Answer the forensic questions (before running anything)
They are worth points and the evidence may disappear. Look at users, files, shares, scheduled tasks, and logs while they are untouched.

### 3. Copy the folder to the image
Copy the whole `WindowsServer` folder to the image, for example to `C:\CP\WindowsServer`. (Copy/paste through the VM tools, a shared folder, or download the repository ZIP from GitHub inside the VM.)

### 4. Fill in `server-config.json`
Open it in Notepad. Fill in the top section from the README — see [Filling in server-config.json](#filling-in-server-configjson) for examples. Save it. If the script later says *"not valid JSON"*, you are missing a comma or a quote.

### 5. Dry run (changes nothing)
Right-click **PowerShell** > *Run as administrator*, then:

```powershell
cd C:\CP\WindowsServer
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
Get-ChildItem -Recurse | Unblock-File
.\Server-Hardening.ps1 -DryRun
```

or run `Start-ServerHardening.bat -DryRun` from an elevated command prompt.

Read the cyan `Would:` lines. In particular check the **preflight screen**:
- *"Installed roles"* — every role here that the README does not mention is probably a scored "rogue role".
- *"These installed role services are NOT critical and WILL BE STOPPED AND DISABLED"* (red) — if any of them is needed, add its tag to `criticalServices` and dry-run again.

### 6. Take a snapshot (if allowed), note your score

### 7. Real run
```powershell
.\Server-Hardening.ps1
```
Type `YES` at the preflight prompt. It asks before each user removal, share removal, suspicious task, suspicious firewall rule and port-proxy deletion. Answer `y` or `n` (Enter = no). Use `-Force` only when you are sure the config is right — it removes the prompts.

### 8. Check the score
Refresh the scoring report. If the score **dropped**, find the change in `hardening.log` (green `CHANGE` lines) and undo it — see [Undoing a change](#undoing-a-change). The most common causes are a missing critical service tag or a missing authorized user.

### 9. Work through the reports
Open the output folder (`C:\CP-Server\<date-time>\`):
1. `SUMMARY.txt` — every `REPORT` (needs review) and `RISK` (probably scored or dangerous) finding in one list.
2. `MANUAL-CHECKLIST.txt` — role-specific manual steps for *this* server.
3. `reports\*.csv` — the details (open in Notepad or Excel).

### 10. Updates early, reboot late
Start Windows Update right after the run (Settings > Update, or `sconfig` option 6). Near the end, **reboot once** (LSA protection, SMB, TLS and feature removals need it) and check the score again.

### Running only part of it
```powershell
.\Server-Hardening.ps1 -ListSteps                 # list step names
.\Server-Hardening.ps1 -Only IIS,FTP              # just the web steps
.\Server-Hardening.ps1 -Skip Features,Files       # everything except these
.\Server-Hardening.ps1 -Only DomainUsers -DryRun  # preview AD user changes
```
It is safe to run again; it skips settings that are already correct and replaces its own firewall rules instead of duplicating them.

---

## Filling in server-config.json

Only the **top section** must be edited for each image. Names are not case-sensitive and a `DOMAIN\` prefix is ignored.

### Critical service tags

| Tag | Use when the README says... | What is protected |
|---|---|---|
| `AD` | domain controller (added **automatically** on a DC) | NTDS, Netlogon, KDC, DFSR, ADWS, W32Time, SMB, AD firewall rules/ports |
| `DNS` | DNS server (added automatically on a DC that runs DNS) | DNS service, port 53 |
| `DHCP` | DHCP server | DHCPServer, UDP 67 |
| `HTTP` | web site / IIS / Apache must stay up | W3SVC, WAS, Apache, ports 80/443, IIS role |
| `FTP` | FTP server (IIS FTP or FileZilla Server) | ftpsvc, FileZilla, ports 20/21 |
| `SMB` | file server / file sharing (added automatically on a DC) | Server service, port 445, File and Printer Sharing rules |
| `Printing` | print server | Spooler, printers |
| `RDP` | Remote Desktop must work | TermService, port 3389 (and NLA/TLS are enforced) |
| `WinRM` | PowerShell remoting / remote management | WinRM, 5985/5986 |
| `SSH` | OpenSSH server | sshd, port 22 (and sshd_config is hardened) |
| `SNMP`, `SMTP`, `SQL`, `Telnet`, `VNC`, `WebDAV`, `VPN`, `WDS`, `NFS`, `WINS` | that service is required | its services, ports and features |

A tag that is **not** listed makes the script stop and disable that role's services if they are installed (shown in red in the preflight). `SQL` and `WinRM` services are never auto-disabled through this rule (only `SQLBrowser` and `WinRM` from the static list).

### Example 1 — domain controller + DNS
```json
"authorizedAdministrators": ["jdoe", "asmith"],
"authorizedUsers": ["bwayne", "ckent", "dprince"],
"criticalServices": ["AD", "DNS"],
"groups": { "Accounting": ["bwayne", "ckent"] },
"requiredShares": [],
"defaultPassword": "Cyb3rP@triot!2026x"
```

### Example 2 — member web server with FTP and RDP
```json
"authorizedAdministrators": ["webadmin"],
"authorizedUsers": ["dev1", "dev2"],
"criticalServices": ["HTTP", "FTP", "RDP"],
"remoteDesktopUsers": ["webadmin", "dev1"],
"requiredSoftware": ["FileZilla"]
```

### Example 3 — file server
```json
"authorizedAdministrators": ["admin1"],
"authorizedUsers": ["user1", "user2", "user3"],
"criticalServices": ["SMB"],
"requiredShares": ["Public", "HR"]
```
If SMB is critical and `requiredShares` is **empty**, no share is removed (report only). List the README's shares to let the script remove the others.

### defaultPassword
Every authorized user except you gets this password. It must meet the policy (default **14+ characters, 3 of upper/lower/digit/symbol**), otherwise the script refuses to change passwords. Leave it empty to be prompted. Write it down.

### Options
Everything under `_OPTIONS` has safe defaults and an explanation next to it. The ones you are most likely to change:

| Option | Default | Change when |
|---|---|---|
| `users.unauthorizedUserAction` | `Remove` (asks per user) | `Disable` if you want to be extra careful |
| `roles.removeUnneededRoles` | `false` | set `true` after the dry run shows only roles the README does not need |
| `iis.disableAnonymousAuth` | `false` | the README says the site is internal/authenticated only |
| `ftp.disableAnonymous` | `true` | the README says anonymous FTP is allowed |
| `misc.removeWsusRedirect` | `true` | the README says to use a WSUS server |
| `misc.filesAction` | `Report` | `Quarantine` to move found files to `C:\CP-Quarantine` (never deleted) |
| `accountPolicy.*` | 14 / 60 / 1 / 24 / lockout 5 / 30 / 30 | the README asks for different numbers |
| `misc.enableIEEnhancedSecurity` | `true` | you still need to browse on the server (turn it on later) |
| `misc.chromePolicies` | `false` | the README requires Google Chrome (security policies + keep Chrome updates allowed) |
| `misc.setChromeDefaultBrowser` | `false` | the README says Chrome must be the default browser |
| `extraServicesToDisable` | `[]` | the README says a tool is not used (e.g. "no centralized maintenance or polling tools" → `SNMP`, `CcmExec`, `Zabbix Agent`) |
| `servicesToKeep` | `[]` | a required program's service must never be disabled (e.g. `{ "name": "gupdate", "startupType": "Automatic" }` for Chrome updates) |

---

## Command reference

| Parameter | Effect |
|---|---|
| `-DryRun` | Print every change (cyan `Would:`), change nothing. Reports are still written. |
| `-Force` | No prompts. Removals happen without asking. |
| `-Only A,B` | Run only those steps. |
| `-Skip A,B` | Run everything except those steps. |
| `-ListSteps` | List the steps and exit. |
| `-ConfigFile <path>` | Use a different config file (e.g. one per practice image). |
| `-OutputPath <folder>` | Change the output folder (default `C:\CP-Server\<date-time>`). |

Log colours: green `CHANGE` = done, cyan `DRYRUN`, magenta `REPORT` = review, dark yellow `RISK` = likely scored/dangerous, yellow `WARN`, red `ERROR`.

---

## What each step does

Point-loss risk: **None** = only hardening/reporting; **Low** = could only matter on an unusual image; **Medium** = can cost points if `server-config.json` is wrong. The *Safeguard* column says what prevents it.

| Step | What it does | Point-loss risk / safeguard |
|---|---|---|
| **Backup** | Exports secpol, auditpol, firewall, services, users/groups (or AD users/groups + all GPOs on a DC), share permissions, installed features, IIS config (`Backup-WebConfiguration`), DNS records, key registry hives, hosts, local GPO files. | None |
| **Inventory** | Reports installed roles/features, **possible rogue roles**, listening ports, processes running from odd folders. | None (report) |
| **AccountPolicy** | Password length/age/history/complexity, no reversible encryption, lockout 5/30/30, no anonymous SID/name translation, force logoff, Guest off. **On a DC it edits the Default Domain Policy** with `Set-ADDefaultDomainPasswordPolicy` (local policy does not apply to domain accounts). | Low. Values are in config. |
| **AuditPolicy** | Advanced audit (48 subcategories incl. DS Access, Kerberos), legacy categories = Success+Failure, "force subcategory override", command line in process events. | None |
| **UserRights** | Member server: full CIS-style user-rights set by SID (Act as OS = nobody, Debug = Admins, Deny Guests, etc.). Rights IIS/SQL need (replace token, generate audits, adjust quotas, logon as service/batch) are **not** overwritten — only Everyone/Guests/Users/Anonymous are stripped from them. **DC:** removes Everyone/Users/Guests/Domain Users/Anonymous from dangerous rights in the **Default Domain Controllers Policy** file in SYSVOL, removes Authenticated Users from "Add workstations to domain", bumps the GPO version, runs `gpupdate`. Original saved. | Low. Deny rights are never shrunk; Administrators and service SIDs are always kept. |
| **LocalUsers** (member/standalone) | Removes (asks) or disables unauthorized users, demotes unauthorized admins, adds missing admins, strips standard users from Backup Operators / Power Users / Remote Management Users / etc., sets passwords, clears *never expires*, requires passwords, un-hides hidden users, disables Guest/DefaultAccount/built-in Administrator, creates README groups. | **Medium** if a user is missing from the config. *Safeguards:* asks per user; never removes you, built-in accounts, or **any account a service, scheduled task or IIS app pool runs as**; skipped entirely if both user lists are empty. |
| **DomainUsers** (DC) | Same for **Active Directory**: unauthorized AD users removed (asks), privileged groups cleaned (Domain/Enterprise/Schema Admins, Administrators, Account/Server/Print/Backup Operators, GP Creator Owners, Key Admins, DnsAdmins), missing admins added to Domain Admins, passwords set, and for every user: no *never expires*, no reversible encryption, **Kerberos pre-auth required (AS-REP roast)**, no *password not required*, no unconstrained delegation. SIDHistory reported. Domain Guest disabled. | **Medium** if a user is missing. *Safeguards:* asks per user; skips krbtgt, Administrator, Guest, accounts with SPNs, service accounts, and you. Built-in Administrator is **not** disabled on a DC by default. |
| **ADHardening** (DC) | Finds non-default accounts with **DCSync** rights or full control of the domain root / **AdminSDHolder** and removes them (asks). Removes Everyone/Anonymous from **Pre-Windows 2000 Compatible Access**, disables **anonymous LDAP** (dsHeuristics), **MachineAccountQuota = 0**, protects OUs from accidental deletion, fixes the **DSRM logon backdoor**, reports weak **fine-grained password policies**, **GPP cpassword** files in SYSVOL, SYSVOL scripts, krbtgt age, unconstrained-delegation computers, AdminCount users, trusts. | Low |
| **Registry** | ~190 security options: UAC, logon, LSA (NTLMv2 only, no LM hash, no anonymous enumeration, LSA protection, WDigest off, Kerberos AES), Netlogon secure channel, **ZeroLogon enforcement (DC)**, **LDAP signing & channel binding (DC)**, hardened UNC paths, SMB signing, null sessions, RDP (NLA/TLS when critical, off otherwise), Remote Assistance off, WinRM no Basic/unencrypted, LLMNR/mDNS off, AutoPlay off, Installer elevation off, PrintNightmare mitigations, PowerShell logging, event log sizes, Defender/Update policies that turn them off removed, **WSUS redirect removed**, **IE Enhanced Security Configuration ON**, anti-tamper policies (DisableCMD/TaskMgr/regedit) removed, Winlogon Shell/Userinit reset, **SCHANNEL: SSL2/3, TLS1.0/1.1, RC4/DES/3DES off**, .NET strong crypto. | Low. Role-specific values only apply when relevant. TLS changes can break *very* old clients (none on CP images). |
| **Firewall** | All profiles on, block inbound by default, logging, disables remote-management/discovery rule groups and groups of **non-critical** roles, adds block rules for risky ports **except ports of critical services** (a block rule beats an allow rule), opens critical-service ports, finds **rogue inbound allow rules** (backdoor ports / programs in Temp/AppData) and disables them (asks). Removes attacker GPO "firewall off" values. | Low. *Safeguard:* critical tags (AD/DNS/SMB implied on a DC). |
| **PrintServer** | Printing critical: report printers and drivers. Not critical: remove printers. | Low |
| **Services** | Disables insecure services (Remote Registry, UPnP, SSDP, Telnet, SNMP Trap, Web Management Service, Spooler unless printing, WinRM unless critical, remote-control tools…) **and services of installed roles that are not critical** (listed in the preflight). Keeps Event Log, Firewall, Defender, Update, Time (DC) and every critical service running/automatic. Quotes unquoted service paths. Reports services running as users / outside Windows. | **Medium** if a needed role is not tagged critical. *Safeguard:* red preflight list, scoring-engine services never touched. |
| **Shares** | Reports every share, share permissions and **NTFS write access for Everyone/Users**; flags shares of `C:\`, `C:\Windows`, etc.; removes non-default shares not in `requiredShares` (asks; folder kept); on remaining shares **removes Everyone/Anonymous/Guests from share permissions and gives Authenticated Users the same access (max Change)**; access-based enumeration on. | **Medium** if a required share is not listed. *Safeguards:* asks per share; ADMIN$/C$/IPC$/print$/NETLOGON/SYSVOL never touched; SMB critical + empty list = report only. |
| **SMB** | SMB1 off, SMB2 on, signing required (server+client), SMB1 access auditing, insecure guest logons off. | Low |
| **IIS** | Directory browsing off (server, sites, apps), logging on, Server header & X-Powered-By removed, TRACE/TRACK denied, double-escaping denied, detailed errors local only, handler Write permission removed, ASP.NET debug/trace off, customErrors not Off, **LocalSystem app pools → ApplicationPoolIdentity**, admin anonymous-user → IUSR, WebDAV authoring off if not needed. Reports sites, bindings, auth, **possible web shells**, non-default wwwroot files, non-native modules. | Low. Anonymous auth is **not** turned off by default (public sites need it). Backup + `Restore-WebConfiguration` available. |
| **FTP** | Anonymous FTP off + basic auth on, logging on, FTPS required when a certificate exists, **anonymous write removed**, logon-attempt restriction (4 failures / 30 s). Reports FileZilla Server if present. | Low (set `ftp.disableAnonymous=false` if anonymous is required) |
| **DNS** | Zone transfers off, zone notifications to secondary servers off, NS records for other servers flagged, secure dynamic updates (AD zones), no nonsecure updates (file zones), cache pollution protection, cache locking 100%, global query block list, response rate limiting, event logging all, debug logging on, **ServerLevelPluginDll backdoor removed**. Reports zones, non-standard root hints, forwarders, wildcard records, DnsAdmins members. | Low |
| **DHCP** | Audit log on, DNS updates only on client request, name protection. Reports scopes, options (rogue DNS/router), filters, authorization. | None/Low |
| **RemoteAccess** | RDP port check, Remote Desktop Users = `remoteDesktopUsers` (when given), Server Manager remote management off (when WinRM not critical), sshd_config hardened (when SSH critical), administrators_authorized_keys reported. | Low |
| **Features** | Uninstalls SMB1, PowerShell 2.0, Telnet/TFTP clients, Simple TCP/IP. With `removeUnneededRoles=true` also uninstalls non-critical roles (IIS, FTP, WebDAV, SNMP, SMTP, Fax, WDS, WINS, NFS, DHCP, DNS, RRAS, RDS, Print). | Low by default; **Medium** with `removeUnneededRoles`. Reboot needed. |
| **Defender** | Reinstalls the Defender feature if removed; real-time, behaviour, IOAV, script, archive, cloud, PUA on; **removes all exclusions**; signature update; quick scan; reports past detections. | None |
| **WindowsUpdate** | Re-enables update services, starts a scan, reports last installed update. | None |
| **Tasks** | Reports all non-Microsoft tasks, **disables** (never deletes) suspicious ones (encoded PowerShell, downloads, nc, temp paths, `net user /add`, mimikatz…). Asks first. | Low |
| **Hosts** | Reports and resets the hosts file (copy kept), reports and deletes **netsh portproxy** tunnels (asks). | Low (forensics!) |
| **GroupPolicy** | Parses the **local GPO** (`Registry.pol`) and flags settings that weaken security (they would undo the registry fixes at the next refresh); saves `gpresult.html`; on a DC lists all GPOs, saves all GPO settings as HTML, warns if a default GPO is missing. | None (report) |
| **Persistence** | Run keys, Startup folders, LSA packages (password filters), AppInit/AppCert DLLs, BootExecute, Winlogon Notify, netsh helpers, print monitors, time providers, svchost DLLs outside System32, IFEO/SilentProcessExit, WMI subscriptions. **Fixes**: IFEO debugger on accessibility programs (removed), replaced sethc/utilman/osk (`sfc /scanfile`). | None/Low |
| **Software** | Reports installed programs, prohibited programs, hacking-tool executables. Uninstall is opt-in. | None by default |
| **Files** | Reports media files, credential dumps (`.dit`, `.hiv`, `.kirbi`), password files, files in `C:\`, unusual root folders; searches share folders too. **Never deletes.** Optional quarantine (move). | None by default |
| **BPA** | Runs Microsoft's **Best Practices Analyzer** for every installed role and exports Errors/Warnings. | None |
| **Checklist** | Writes `MANUAL-CHECKLIST.txt` for the roles on this server. | None |

---

## What can be deleted or lost

| Action | Default | Can it remove forensic evidence? | Can it cost points? | How to recover |
|---|---|---|---|---|
| Remove unauthorized **local/AD user** | On, asks per user | **Yes** (profile, group membership) | Yes, if the user is authorized but missing from the config | Recreate the user with the same name (usually restores the scored item); AD: Recycle Bin if enabled |
| Demote **admin** / clean privileged groups | On | Group membership history | Yes, if an admin is missing from `authorizedAdministrators` | Re-add to the group |
| Set **passwords** | On | No | No (you keep yours) | – |
| Remove **share** | On, asks per share | The share definition only. **Files stay.** | Yes, if a required share is not in `requiredShares` | `New-SmbShare` with the path in `backup\shares.csv` |
| Change **share permissions** | On | No | Rarely (Everyone → Authenticated Users, same access, max Change) | `backup\shares.csv` |
| **Reset hosts file** | On | **Yes** (entries) | No | `backup\hosts.before-reset` |
| **Delete port proxy** | On, asks | Yes | No | `netsh interface portproxy add …` |
| Remove **Defender exclusions** | On | The exclusion list (it is in `defender-exclusions.csv`) | No | – |
| **Disable** suspicious **task** | On, asks | No (task is kept) | No | Enable in Task Scheduler |
| **Disable** suspicious **firewall rule** | On, asks | No (rule is kept) | Rarely | Enable in `wf.msc` |
| Disable **services** | On | No | **Yes, if a needed role is not tagged critical** | `Set-Service <name> -StartupType Automatic; Start-Service <name>` |
| Remove **printers** | On when Printing not critical | Printer list | Rarely | Re-add printer |
| Uninstall **features** (SMB1, PS2, Telnet/TFTP clients) | On | No | Practically never | `Install-WindowsFeature <name>` |
| Uninstall **roles** | **Off** | Role config | **Yes** if needed | `Install-WindowsFeature` (+ reconfigure) |
| Remove **hidden-user** registry entries | On | No | No | – |
| IFEO debugger removal / `sfc` on sethc etc. | On | The backdoor itself | No | – |
| DSRM / DNS plugin DLL / WSUS redirect values | On | The value (logged) | No (unless README wants WSUS) | Value is in the log |
| Delete **files** | **Never** | – | – | – |
| Uninstall **software** | **Off** | – | – | – |
| Delete **tasks** | **Never** (disabled only) | – | – | – |

---

## Client script vs. server script

What was checked from the client script, and what happens to it on Server:

### Kept (scored on both)
Password/lockout policy, audit policy, user rights, users/admins/Guest, UAC, LSA/NTLM/SMB security options, firewall, insecure services, SMB1/PowerShell 2.0, Defender, Windows Update, scheduled tasks, hosts file, persistence checks, prohibited software/files, screen saver, AutoPlay, RDP/Remote Assistance.

### Changed for Server
| Item | Client script | Server script | Why |
|---|---|---|---|
| Password policy | `secedit` | `secedit` on member/standalone; **Default Domain Policy** on a DC | On a DC the local policy does not apply to domain accounts. |
| User rights | Full set, skipped on DC | Server-safe set; **DC: cleans the Default Domain Controllers Policy** | IIS/SQL need some rights; on a DC the GPO wins. |
| Users | Local only, skipped on DC | Local on member servers, **AD users and privileged AD groups on DC** | DC images score AD users/groups. |
| Services | Disables W3SVC, DNS, etc. based on tags | Same idea, but **AD/DNS/SMB auto-protected on a DC**, Netlogon/KDC/NTDS/DFSR/W32Time never touched, preflight lists exactly what will stop | Disabling DNS/SMB on a DC breaks the domain (and the score). |
| Firewall | Blocks 445/139/135… unless tagged | Same, but AD ports never blocked on a DC; role firewall groups follow tags; rogue-rule detection | Block rules override allow rules. |
| Shares | Remove non-default shares | Plus **share permission fixing**, NTFS write report, dangerous-path detection, NETLOGON/SYSVOL/print$/CertEnroll protected | File servers score permissions, not just existence. |
| Optional features | `Disable-WindowsOptionalFeature` | `Uninstall-WindowsFeature` (server feature names like `FS-SMB1`) + roles | Server uses Server Manager features. |
| NullSessionPipes | Empty | Empty on member; `LSARPC,NETLOGON,SAMR` on DC | A DC needs these pipes. |
| RestrictRemoteSAM, CachedLogonsCount, LocalAccountTokenFilterPolicy | All machines | Member servers only | Not applicable / harmful on a DC. |
| Built-in Administrator | Disabled | Disabled on member servers; **not** on a DC by default | Often the account the DC image expects. |
| SMBv1 client driver | Always disabled | Only if the Workstation service does not depend on it | Otherwise Workstation + Netlogon fail. |

### Not used on Server (removed or report-only)
| Client item | Reason |
|---|---|
| Xbox/Maps/Store app removal, Chrome/Edge/Firefox policies | Not present / rarely scored on Server images. (Run the client Browsers step if the README lists a browser.) |
| `wscsvc` / Security Center | Does not exist on Server. |
| Store apps report | Server has almost none. |

### New server-only items
Roles & rogue roles, IIS, FTP, DNS, DHCP, print server, AD users/groups/flags, Pre-Windows 2000 group, anonymous LDAP, MachineAccountQuota, DSRM backdoor, GPP passwords, fine-grained password policies, Default Domain Controllers Policy rights, LDAP signing/channel binding, ZeroLogon, Kerberos AES, IE Enhanced Security Configuration, Server Manager remoting, share permissions, TLS/SCHANNEL, local GPO analysis, domain GPO reports, port proxy, web shells, DNS plugin DLL, BPA, manual checklist.

---

## Output folder

`C:\CP-Server\<yyyyMMdd-HHmmss>\`

| Item | Contents |
|---|---|
| `SUMMARY.txt` | **Start here.** All REPORT and RISK findings. |
| `MANUAL-CHECKLIST.txt` | What to do by hand on this server. |
| `hardening.log` | Every action (CHANGE / ERROR / WARN / REPORT / RISK). |
| `transcript.txt` | Full PowerShell transcript (not written in dry runs). |
| `backup\` | State before the run. |
| `reports\` | CSV/HTML reports: `possible-rogue-roles`, `shares-and-permissions`, `shares-ntfs-broad-write`, `ad-users`, `iis-possible-webshells`, `local-gpo-registry-settings`, `backdoor-checks`, `scheduled-tasks`, `prohibited-files`, `bpa-noncompliant`, `gpresult.html`, `domain-gpos.html`, … |

---

## Undoing a change

Every change is a green `CHANGE` line in `hardening.log` that names the exact setting, old value and new value.

```powershell
# Security policy / user rights (member server)
secedit /configure /db C:\Windows\Temp\restore.sdb /cfg .\backup\secpol.inf
# Audit policy
auditpol /restore /file:.\backup\auditpol.csv
# Firewall
netsh advfirewall import .\backup\firewall.wfw
# Registry (repeat per file)
reg import .\backup\registry-1.reg
# A service
Set-Service W3SVC -StartupType Automatic; Start-Service W3SVC
# IIS configuration
Import-Module WebAdministration; Get-WebConfigurationBackup; Restore-WebConfiguration -Name CP-Server-<timestamp>
# Default Domain Controllers Policy rights (DC)
#   copy backup\DDCP-GptTmpl.inf back to
#   C:\Windows\SYSVOL\domain\Policies\{6AC1786C-016F-11D2-945F-00C04fB984F9}\MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf
#   then: gpupdate /force
# All domain GPOs (DC)
Restore-GPO -All -Path .\backup\GPOs
# A removed feature
Install-WindowsFeature FS-SMB1
# A removed share
New-SmbShare -Name Public -Path D:\Public -FullAccess "Administrators"
```

---

## Troubleshooting

| Problem | Fix |
|---|---|
| *"running scripts is disabled"* | Use `Start-ServerHardening.bat`, or `Set-ExecutionPolicy -Scope Process Bypass -Force` first. |
| *"cannot be loaded… not digitally signed"* / Zone warning | `Get-ChildItem -Recurse \| Unblock-File` in the folder. |
| *"The script contains #requires … elevated"* | Open PowerShell with *Run as administrator*. |
| *"not valid JSON"* | A comma or quote is missing in `server-config.json`. Paste it into any JSON validator. |
| *"Unknown critical service tag"* | Use only the tags in the table above. Spelling matters (e.g. `HTTP`, not `IIS`); upper/lower case does not. |
| Defender blocks/quarantines the script | Restore it from Windows Security > Protection history, or add the folder as an exclusion **temporarily** (the Defender step removes all exclusions, including that one, at the end). |
| secedit *"returned 1"* | Some value was rejected; see `C:\Windows\security\logs\scesrv.log`. The others still applied. |
| A DC still shows old password policy in secpol.msc | Run `gpupdate /force`, then reopen. The real value is in gpmc.msc > Default Domain Policy. |
| A setting keeps coming back | A local or domain GPO is re-applying it. Check `local-gpo-registry-settings.csv` / `gpresult.html` and fix it in gpedit.msc / gpmc.msc. |
| IIS settings skipped | Install *Web-Scripting-Tools* (IIS Management Scripts and Tools) so the WebAdministration module exists. |
| Score dropped after the run | Search the log for the matching service/user/share/feature and undo that one change. Most often: a critical tag or an authorized user was missing from the config. |
| Server Manager shows "WinRM" errors | Expected when WinRM is not critical (it is disabled). Add `WinRM` to `criticalServices` if the README needs remote management. |

---

## Manual work the script leaves to you

The script also writes a tailored `MANUAL-CHECKLIST.txt`. The general list:

- **Forensic questions** (first!).
- **Remove rogue roles/features** in Server Manager > Manage > Remove Roles and Features (see `possible-rogue-roles.csv`), or enable `roles.removeUnneededRoles`.
- **Uninstall prohibited software** (appwiz.cpl) and **delete prohibited files** after forensics.
- **Delete** malicious scheduled tasks, services and autostart entries the script reported/disabled.
- **IIS**: browse the site first; review each site's bindings, authentication, SSL, physical path/“Connect as”, and NTFS permissions on the web folders; remove unused role services (CGI, WebDAV, ASP, IIS 6 compatibility).
- **FTP**: authorization rules, user isolation, FTPS certificate.
- **DNS**: skim zone records for hijacks; root hints; forwarders.
- **DHCP**: scope options 003/006.
- **AD**: compare every user and group with the README in dsa.msc; review GPOs in gpmc.msc (Default Domain Policy, Default Domain Controllers Policy, plus any extra GPO linked to the domain); delete weak PSOs; Kerberos policy.
- **Shares**: NTFS permissions on share folders (`shares-ntfs-broad-write.csv`).
- **Local Group Policy** (gpedit.msc): set suspicious settings to *Not Configured*.
- **Updates**: Windows Update + third-party apps required by the README.
- **Best Practices Analyzer**: `bpa-noncompliant.csv`, or Server Manager > the role > Best Practices Analyzer.
- **Reboot** near the end.

---

## Sources

- Repository client script (`Run-Hardening.ps1`, `modules\`, `config\`) – the shared items and the safety model.
- [BaiqingL/CyberPatriotScripts](https://github.com/BaiqingL/CyberPatriotScripts) – Windows batch script (registry/service lists). Several of its choices are deliberately **not** used here because they break servers: disabling DNS, NtFrs, Dfs, VSS and MSDTC, and turning **off** SMB signing.
- [easw/cyberpatriot](https://codeberg.org/easw/cyberpatriot) – Windows PowerShell/Python scripts (users, shares, features).
- Marshall Cyber Club / GMU *Server Checklist Addition* – IE ESC, rogue roles, BPA, Server Manager remoting, DNS advanced settings/root hints/forwarders/logging, IIS role services and IIS Manager review, DHCP DNS updates, print role services.
- UAA CyberPatriot Windows guide (hackmd) – registry overrides of gpedit, DC GPO notes, share warnings, IE ESC for servers.
- [ehub22/CPWindowsScripts](https://github.com/ehub22/CPWindowsScripts) – role-aware server handling, IIS/FTP/DNS/DHCP/print cmdlets, DC protections.
- [noweshere CyberPatriot Windows 11 / Server 2022 guide](https://gist.github.com/noweshere/1698a71b989c65910feee43206785883) – Server 2022 role review list.
- CIS Microsoft Windows Server Benchmarks (Member Server / Domain Controller profiles) and Microsoft Security Baselines – values for user rights and security options.

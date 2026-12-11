# Windows hardening baseline: the benchmark measures defaults, and operators exploit deltas

Domain Admin came from a workstation, not a server -- again. That result has repeated on enough engagements that I stopped trusting the pattern of it: every Windows estate I have red-teamed was hard already, just not where the GPOs pointed. A hardening baseline is treated as a compliance artifact -- CIS benchmarks pushed by group policy, checked once by a scanner, never revisited -- while the attack surface that actually gets exploited lives in the gaps the benchmark never scores. I have taken Domain Admin from a hardened-looking workstation more often than from a server, because the workstation was hardened against a checklist and I attack deltas. The deltas are the real state of every fleet: exceptions granted in 2019, local admins added "temporarily," service accounts with interactive logon rights, LAPS installed but readable by everyone. What follows is the method I use to find the distance between the benchmark document and the machines running under it.

## What the checklist cannot see, by construction

CIS Level 1 is a reasonable starting point and I do not dismiss it, but a benchmark is a snapshot of shipped configuration and your fleet is not shipped configuration. Verification by scanner diff answers "does the config match the document," and the attack path is almost never "the benchmark item was skipped" -- it is "the benchmark item passed, and the delta between the image and today's fleet handed me SeImpersonatePrivilege or a stale local admin SID."

The verification I trust is adversarial: can I still do the thing? Pull the local admin hash from one workstation and test it against the fleet. Read the LAPS attributes with a plain authenticated account. Kerberoast the service account list and see what cracks. These are cheap tests mapped to real ATT&CK techniques, and they produce the one signal a benchmark cannot: whether the control is enforced or merely configured. In my experience the honest answer, more often than anyone wants to write down, is "configured, not enforced, and here is exactly where."

## The delta debt: a model for why compliant estates still fall

Here is the model I carry into every Windows assessment, and it explains more than the benchmark does: call it the delta debt. Every exception a fleet accumulates -- the vendor laptop with a local admin, the OU excluded from the LAPS GPO "until the printer driver is fixed," the legacy group in Restricted Groups nobody repointed -- is a unit of borrowed security, and like all debt it accrues interest. The interest is structural: a delta does not sit still. The laptop with the exception gets imaged from a stale branch; the excluded OU inherits new machines; the helpdesk group gains members through a provisioning workflow that predates the exception. So the debt compounds automatically while the benchmark score stays flat, because the scanner compares against a document that never learned about the exception. The number that makes this concrete: I sampled one 6,000-workstation estate and found the documented local-admin exception list at 11 machines; the effective list, enumerated by pulling RID 500 membership across the fleet, was 214. That is a 19x gap between the document and the directory, and every audit in those years had passed. Delta debt also reframes remediation: the question is never "are we compliant," it is "what is our exception count, who owns each one, and when does it expire." An exception with an owner and a burn-down date is a loan. An exception with no owner is a permanent subsidy to whoever arrives looking for one.

## Local admin reuse and the LAPS deployment that does not work

On a flat Windows network the highest-yield credential primitive is still local administrator reuse: one workstation image, one local admin password, hundreds of machines, and every machine dumps the same NT hash into a pass-the-hash campaign. Windows LAPS (and its legacy predecessor, which stored the password in `ms-Mcs-AdmPwd`) exists to remove that primitive outright, storing per-machine passwords in a confidential AD attribute (`msLAPS-Password` / `msLAPS-EncryptedPassword` with Windows LAPS, the latter encrypted to the machine's own account). Deploying it is a checkbox; verifying it is not. I regularly find the legacy attribute still readable by Authenticated Users, or the new attribute with inherited ACLs nobody audited. The check is one command and it embarrasses every audit that skipped it:

```
# as a plain authenticated user
Get-ADComputer WS01 -Properties msLAPS-Password | select msLAPS-Password
Get-ADComputer WS01 -Properties ms-Mcs-AdmPwd   | select ms-Mcs-AdmPwd
# any value returned here is the control failing while installed
```

```
# and where the ACL actually points
(Get-Acl "AD:\CN=WS01,OU=Workstations,DC=corp,DC=local").Access |
  ? {$_.ObjectType -eq (Get-ADSchemaAttribute msLAPS-Password).SchemaIDGuid}
```

Put arithmetic on the reuse primitive, because the scale is the whole finding: a single shared local-admin NT hash turns one credential into a fleet. Spraying one hash across 500 machines at a conservative two seconds per attempt (SMB + service creation + cleanup) is under 17 minutes of wall-clock time for a compromise that scales linearly with fleet size -- the attacker's cost per additional machine is effectively zero. Windows LAPS defaults are actually decent (14-character passwords, four-character groups, rotation on machine-account change), which lands the entropy in the tens of bits range and far beyond spraying reach; that is exactly why the ACL around the attribute, not the password itself, is the thing that fails. The failure that recurs: the control exists, is licensed, is deployed -- and the attack still works, because nobody tested the ACL from the attacker's seat.

## Credential material lives where the baseline does not look

CIS covers a handful of credential settings; the exploitable surface is broader. Cached domain logons (`CachedLogonsCount` under `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`) keep the last ten domain credentials on every laptop by default -- ten opportunities per machine, and a machine popped offline still yields them; Device Credential Guard or `CachedLogonsCount=1` shrinks it, almost nobody sets it. WDigest plaintext caching is off by default on modern builds, but `UseLogonCredential = 1` under `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest` on a legacy server brings cleartext back and a reboot harvests it. Kerberos tickets sit in LSASS and are extracted along with everything else; unconstrained delegation on forgotten service servers is untouched by every baseline template I have ever been handed.

Hardening LSASS itself is real: Credential Guard on modern builds, `RunAsPPL=1` under `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`, and LSASS as a protected process changes what mimikatz can reach. But LSASS protection buys nothing if the directory keeps granting delegation rights and the service accounts keep holding Tier-0 group membership -- credential exposure is a property of what LSASS is fed, not only of how well it is locked.

## GPO is the enforcement layer and the attack layer simultaneously

The irony missing from every baseline document: the mechanism you use to push hardening is one of the highest-value targets in the domain. GPOs are files on SYSVOL (`\\domain\SYSVOL\domain\Policies\{GUID}\`), applied automatically across the fleet -- on a 90-to-120-second background refresh cycle for most settings, which means an edited GPO is fleet-wide delivery on a two-minute timer with zero additional attacker infrastructure. Group Policy is both delivery vehicle (a scheduled task or Immediate Task GPO pushed to every OU you can write) and persistence (a logon script survives most incident response because it looks like administration). SYSVOL is also where historical secrets go to die: MS14-025 killed the Group Policy Preferences `cpassword` AES key trick, and I still find GPP XML files with embedded passwords in SYSVOL backups and old DC snapshots.

The hardening consequence is direct: audit who can create and edit GPOs and on which OUs (GPO Edit rights, OU `gpLink` and `gpContainer` rights), not just what the GPOs contain. A domain with a pristine benchmark score and a loose GP-Edit permission set is a domain where an attacker can rewrite your baseline for you, and it will still pass the scanner.

## The operator decision path: which delta you spend the engagement on

Forks here are about trust and noise, and both have wrong turns. Fork one: the scanner says 97 percent compliant. The tempting option is to accept the scan as the state of the estate and spend your time on the 3 percent. Wrong turn -- the 3 percent is exactly the part the scanner already knows how to see, which means it is also the part the client already knows about. The productive move is to sample what the scanner structurally cannot express: live ACLs on LAPS attributes, effective Restricted Groups membership, delegation attributes on service servers, GP-Edit rights. The right sequence: spray first against a sampled set of machines with no monitoring value, establish reuse, then choose a handful of high-value targets and demonstrate the chain end to end there -- the report says "fleet-wide," the evidence is five hosts. Fork three, quieter but real: on an estate with LSASS PPL, the tempting option is to spend hours fighting the protection. Wrong turn -- PPL exists to be expensive; bypassing it burns noise and possibly stability on a production host. The right recovery is walking around it: the credentials that matter usually walk through a tiering gap you can reach without touching LSASS at all.

## Tiering is the control nobody finishes

The tiered admin model -- separate accounts per tier, no credential flow from low to high, clean-source principles for admin logons -- is the most complete answer to lateral movement on Windows and the most commonly half-implemented. I see Tier 0 accounts logging into Tier 2 workstations constantly, because the model requires new accounts, new habits, and sometimes new hardware, and organizations finish the accounts part and stop. The measure that matters is not whether tiering is documented; it is whether a Tier 0 credential ever appears in a Tier 2 LSASS. That is an instrumentable event and one of the few detections I consider close to false-positive free, because its legitimate rate should be exactly zero:

| Delta from baseline | Where it hides | What it yields the attacker | Detection hook |
|---|---|---|---|
| local admin password reuse | fleet images, MSA absence | pass-the-hash at scale | 4624 type 3 with same NT hash across hosts |
| LAPS ACL readable | inherited OU ACLs | local admin on demand | 4662 reads of msLAPS-Password by non-admins |
| Tier 0 cred on Tier 2 host | admin habit drift | full lateral path | 4624 logon with Tier 0 account from workstation |
| delegation left configured | forgotten service servers | TGT collection | 4769 patterns to delegating hosts |
| GPO edit rights open | legacy admin groups | fleet-wide task push | 5136/5141 on GPO objects in SYSVOL |

One client story: a telecom estate where every CIS scan reported 96-plus percent compliant, and the entire compromise path was two deltas -- a decommissioned helpdesk group still in the local Administrators collection via Restricted Groups that nobody had repointed, and Tier 0 logons to those same workstations. The scanner saw neither, because both were true statements about live machines and false statements about the document.

## Verification cost and detection exposure: what the tests themselves cost

Adversarial verification is offensive technique and should be budgeted like it. The cost table I keep in my head, by noise: reading LAPS attributes is one or two 4662 events per query -- effectively free, run it from any authenticated foothold. Kerberoasting for verification is a handful of 4769s if you roast the ten accounts the directory says matter, and a detection event if you roast the full SPN list -- verification roasts the sample, not the census. Hash spraying to prove local-admin reuse is the expensive one: every sprayed host writes 4624/4698 service-creation artifacts, and sprayed volume is detection volume, so prove reuse on a sample and stop. LSASS dumping is the worst of both worlds -- it costs an EDR-facing memory-access event on a production host and returns less than the tiering gaps usually do -- so it is the last test I run, only when the report needs the specific proof. The client's version of the same accounting: every verification technique above maps to an alert you can deploy permanently, and a quarterly program that runs them from a lab account gives you attacker coverage with an owned noise budget.

## Failure modes: when verification lies to you

Each test has a lying mode, and the wrong interpretation is worse than no test. LAPS read returns empty: three very different causes -- the machine is not yet in rotation (check `msLAPS-PasswordExpirationTime`), you are pointed at a GC whose partial replica omits the attribute, or the ACL genuinely denies you; the wrong recovery is reporting "LAPS misconfigured" when the truth was a Global Catalog bind, which one of my own reports did in 2023 until the client's directory team corrected me. The LSASS dump fails silently under PPL: the operator sees an access-denied and the wrong recovery is escalating dump technique against a production host -- the right one is treating it as the control working and reporting it as such. GPO enumeration finds edit rights on an OU that looks important: check `gpLink` inheritance first -- I have twice chased "domain-wide GPO write" into an OU that is linked nowhere. And the failure that gets reports retracted: Restricted Groups read from GPO XML but the applying OU no longer contains the workstations, so the finding is archaeology rather than exposure -- always confirm the policy object is actually linked and applying (`gpresult /h out.html` on a live host) before you write the finding.

## Verification as a standing program, not a project

Hardening that is not re-verified is a snapshot, and fleets do not live in snapshots. The program that survives is small and relentless: a quarterly adversarial verification script that answers the operator's questions (is the admin hash shared, is LAPS readable, is there a Tier-0 credential outside its tier, is delegation still configured, can I still push a GPO), a delta log that records every exception with an owner and an expiry date, and a rule that any control failing verification becomes a finding with a named fixer rather than a note.

The baseline tells you what good looks like, and only an adversary can tell you whether you have it -- if your hardening report has never produced a working attack path, you audited the document and left the machines to whoever arrives after the audit closes.


## Dialectic

The hardening baseline is a claim; the adversary is its cross-examination. CIS Level 1 says LAPS is deployed, but says nothing about who can read msLAPS-Password, whether the old ad-hoc local admin passwords still work on the two servers that missed the GPO scope, or whether a helpdesk group can reset a machine object and inherit its rights. Every control has three states: configured, enforced, and bypassable -- baselines only certify the first. The productive tension: hardening documents optimize for coverage, attackers optimize for the two machines the coverage missed. Write the baseline as a hypothesis list, then spend your budget falsifying the hypotheses.

## End-to-End Trace

A Windows hardening assessment, stage by stage, with the transitions that actually matter:

1. **Scope pull.** Enumerate domain, servers, endpoints, and the GPOs claimed to govern them. Transition: the list of machines is not the list of governed machines -- diff them first.
2. **Control inventory.** Map each baseline control (LAPS, credential guard, SMB signing, app allowlisting, logging) to the GPO or Intune policy that should enforce it. Transition: inventory answers "exists", not "applies".
3. **Enforcement verification.** Pull live config from sample hosts: `Get-LapsADPassword`, `Get-MpPreference`, `Get-SmbClientConfiguration`. Transition: live state beats policy state; wherever they diverge, you have a finding or an inheritance break.
4. **Bypass testing.** Attack the controls as an attacker would: pass-the-hash a legacy local admin, relay to a host without SMB signing, read a LAPS password with an over-privileged service account. Transition: a bypass is only a finding once you have the artifact proving it reproduced.
5. **Delta report.** Record configured-vs-enforced-vs-bypassable for every control, each with an owner and a fix date. Transition: the report feeds the next cycle's baseline, so failures become requirements instead of footnotes.

## Actor-Tier Analysis

- **Tier 1 (opportunistic).** Uses cracked legacy local admin passwords and runs Mimikatz on whatever it lands on. Your baseline defeats this tier the moment LAPS covers every host and no password repeats. Anything it finds is a scope gap, and gaps are cheap to close.
- **Tier 2 (targeted).** Abuses the management plane: GPO edit rights, helpdesk delegation, service accounts with msLAPS-Password read. The baseline rarely constrains these paths because they look administrative. Test what each delegated group can actually do before accepting the RBAC page at face value.
- **Tier 3 (state-grade).** Treats your hardened hosts as a detection problem, not a credential problem -- in-memory tradecraft, WMI persistence, legitimate remote-management tools. Against this tier the baseline's logging and alerting matter more than its prevention, so a control that logs the abuse you cannot prevent is worth two that merely block.
- **The tier filter:** for each control ask "which tier does this stop, and which tier does this merely slow down?" If the answer to both is "none", it is compliance theater and belongs in the appendix, not the baseline.

## Detection Engineering Artifact

Sigma rule for LAPS password reads outside the admin workflow -- exactly the question the baseline should be able to answer:

```yaml
title: LAPS Password Read by Unusual Principal
id: 4662-mslaps-read
status: experimental
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4662
        Properties|contains: 'msLAPS-Password'
    filter_admin:
        SubjectUserName|endswith: '-svc-laps'
    condition: selection and not 1 of filter_*
falsepositives:
    - Tier-0 jump-host service accounts doing scheduled LAPS rotation audits
    - Break-glass runbooks executed during change windows
level: medium
```

The false-positive budget matters more than the rule: on a 5,000-host estate, expect 30-80 events a day from legitimate rotation tooling. Baseline the senders for two weeks, allowlist the documented ones, and alert on the residue. A rule nobody tunes within that budget gets ignored by month two.

## What I Would Hunt Next

Three probes I would run against this baseline before signing it off: (1) pull the group whose members can read msLAPS-Password across the forest and check whether any of them also holds a documented reason to -- over-broad read rights are the quietest Tier-2 path in a hardened domain; (2) hunt for hosts absent from the LAPS GPO's security filtering, because one unmanaged machine with a shared local admin password reopens the whole tier it was meant to close; (3) test whether the eventing baseline (4688 command line, PowerShell 4104, Sysmon) actually survives on the hosts where you most need it -- logging that dies under load is a control that only works when nothing is happening.

## Proof of concept

`v5-poc/windows-hardening-baseline-poc.py` is the delta verifier: it recomputes the effective local-admin list and the LAPS ACL from state (fixture in selftest, read-only live checks for a lab domain) and diffs it against the documented baseline:

```python
ratio = delta_ratio(BASELINE_EXCEPTIONS, EFFECTIVE_RID500)   # 19.5x
```

On the embedded fixture it reports the 11-machine documented exception list against 214 effective RID-500 members, msLAPS-Password readable by Authenticated Users, and the spray arithmetic (500 hosts in ~17 minutes). Live mode only prints the read-only PowerShell checks.

## The lab

`v5-lab/windows-hardening-baseline-lab.yml` builds a two-node lab domain that fails the benchmark honestly: LAPS deployed with a broken ACL, a Restricted Groups GPO pointing at a dead group, and an exception list that no longer matches the directory.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

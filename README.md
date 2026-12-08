# Windows Hardening Baseline

Windows hardening fails in two predictable ways: controls are applied once and never verified again, or they are applied blindly and break service accounts until someone rolls them back wholesale. This baseline takes the assessor's view. Every control comes with the exact check that proves whether it is enforced right now, because a GPO link is not an enforcement.

## Where Windows hardening actually fails

The most common gap I find is not a missing control; it is a control that exists in policy and not in reality. GPOs are linked to the wrong OU, blocked by inheritance, or overwritten by local policy on servers built from old images. Credential Guard is licensed but not triggered, LSA protection is set to audit-only, and NTLM auditing logs events nobody reads. The second failure mode is the security stack nobody tuned: Sysmon installed with the default config, PowerShell script-block logging on but transcription and module logging off, command-line process auditing enabled on servers but not on the workstations where the phishing lands. When I assess hardening, I am grading the difference between what the configuration report claims and what the running host does.

## The baseline areas that decide engagements

Authentication controls come first because they cut off entire attack classes. LSA protection blocks LSASS read from untrusted processes, which degrades but does not stop credential theft; the real win is restricting NTLM where the application inventory allows and killing RC4 encryption types for Kerberos. Privilege model comes second: local administrator membership on workstations is the single highest-leverage control in most estates, and tiering that is documented but not enforced by logon restrictions is worth reporting because the attacker's lateral path runs straight through it. Attack surface reduction comes third, with ASR rules rolled out audit-first per ring, and script host lockdown that includes HTA and JScript execution policy, not just Office macros.

Logging is the fourth area, and it is the one where my blue-team side is loudest. A hardened endpoint with no 4688 command-line auditing and no 4104 script-block logging is blind to everything an attacker does after the first minute. The baseline specifies the exact audit policy subcategories, the Sysmon event set worth the telemetry cost, and which of those matter more on servers versus workstations, because one profile for both is how you get either noise or blindness.

## Verification, not declaration

Every control in the baseline ships as a one-line PowerShell check that prints PASS or FAIL with the evidence value, safe to run under a read-only assessment account. Examples of the shape: querying the effective LSA runlevel from the registry on the live host rather than the GPO, enumerating local admin membership through both the group and its nested members, reading the actual NTLM audit level in effect. The distinction matters because I have delivered findings where the configuration document said one thing and the domain controller's own GPO modeling said another; the running host is the only authority.

## Rollout discipline from the incident side

The hardening incidents I have watched all came from the same pattern: a blanket change applied everywhere at once, breaking service accounts that depended on NTLM or on local admin rights nobody had inventoried. The baseline therefore includes an ordering: audit every control for a week and collect the event evidence, apply to a pilot ring that mirrors the service account matrix, then expand ring by ring with a written rollback note per control. CIS Benchmark IDs are cited per control so remediation owners can map work to the standard their auditors already know.

## Detection and reporting angle

The report does not just list gaps; it states what each gap costs in detection terms. No script-block logging means T1059.001 is invisible; no command-line auditing means T1059 and most discovery techniques are invisible. Framing hardening gaps as visibility gaps is what gets logging fixes funded, because CISOs who deprioritize configuration work still fund detection. Reference CIS Controls and the relevant Microsoft baseline per section, and keep the PASS/FAIL evidence table in the appendix so engineers can re-run the checks after remediation.

## Scope and authorization

The verification checks are read-only and intended for hosts you are authorized to assess, whether as an assessor proving gaps or an internal team auditing its own estate. No check modifies configuration, and rollout guidance should be tested against a representative service account inventory before enforcement.
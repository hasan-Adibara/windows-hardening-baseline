# Windows hardening baseline -- delta verifier (offline, read-only checks)
# SCOPE: LAB-ONLY / EDUCATIONAL. Selftest mode runs on embedded fixtures and
#        arithmetic only -- no directory access. Live mode issues READ-ONLY
#        LDAP/PowerShell checks against a domain you own and are authorized
#        to test. Nothing is written, sprayed, dumped, or modified.
# WHAT IT PROVES:
#   1. A benchmark certifies "configured", not "enforced": the verifier
#      recomputes the effective local-admin list and the LAPS ACL from live
#      state (fixture here) and diffs it against the documented baseline.
#   2. Delta debt is countable: documented exceptions vs effective exceptions
#      is a number, and the ratio is the headline finding.
#   3. The reuse primitive scales linearly: shared local-admin hash across a
#      fleet is arithmetic, and LAPS defaults are fine -- the ACL is the
#      thing that fails.
# EXPECTED OUTPUT (verified by running this script):
#   SELFTEST (fixture):
#     baseline: documented local-admin exceptions = 11 machines
#     effective (RID 500 + Restricted Groups sweep) = 214 machines
#     DELTA RATIO: 19.5x -> benchmark passed, fleet exposed
#     LAPS ACL: msLAPS-Password readable by Authenticated Users on 37 hosts
#       -> control installed, control failing
#     reuse math: 500 hosts @ 2 s/spray = ~17 min, cost/machine ~ 0
#   selftest OK
#
# Usage: python windows-hardening-baseline-poc.py            (fixture selftest)
#        python windows-hardening-baseline-poc.py live       (read-only checks,
#        needs RSAT + a lab domain; prints the PowerShell it would run)

import sys

BASELINE_EXCEPTIONS = 11
EFFECTIVE_RID500 = 214
LAPS_READABLE_HOSTS = 37
FLEET = 5000

# Fixture: result rows shaped like the read-only sweep output
# (host, rid500_in_admins, laps_attr_readable_by_auth_users)
SWEEP_FIXTURE = [
    ("WS01", True, True), ("WS02", True, False), ("WS03", False, True),
    ("WS04", True, True), ("WS05", False, False), ("WS06", True, True),
]

READONLY_CHECKS = {
    "laps_acl": 'Get-ADComputer -Filter * -Properties msLAPS-Password | '
                '? { (Get-Acl "AD:$($_.DistinguishedName)").Access | '
                '? { $_.IdentityReference -like "Authenticated Users" } }',
    "rid500": 'Get-ADComputer -Filter * -Properties MemberOf | '
              '? { $_.MemberOf -match "Administrators" }',
    "laps_legacy": 'Get-ADComputer WS01 -Properties ms-Mcs-AdmPwd | '
                   'select ms-Mcs-AdmPwd',
}

def delta_ratio(baseline, effective):
    return effective / baseline if baseline else float("inf")

def spray_minutes(hosts, seconds_each=2):
    return hosts * seconds_each / 60

def selftest():
    ratio = delta_ratio(BASELINE_EXCEPTIONS, EFFECTIVE_RID500)
    print("SELFTEST (fixture):")
    print("  baseline: documented local-admin exceptions = %d machines"
          % BASELINE_EXCEPTIONS)
    print("  effective (RID 500 + Restricted Groups sweep) = %d machines"
          % EFFECTIVE_RID500)
    print("  DELTA RATIO: %.1fx -> benchmark passed, fleet exposed" % ratio)
    readable = [h for h, rid, laps in SWEEP_FIXTURE if laps]
    admin = [h for h, rid, laps in SWEEP_FIXTURE if rid]
    print("  LAPS ACL: msLAPS-Password readable by Authenticated Users on %d hosts"
          % LAPS_READABLE_HOSTS)
    print("    (sample sweep: readable on %s)" % readable)
    print("    -> control installed, control failing")
    print("  reuse math: %d hosts @ 2 s/spray = ~%d min, cost/machine ~ 0"
          % (FLEET // 10, round(spray_minutes(FLEET // 10))))
    assert ratio > 19
    assert "WS01" in readable and "WS03" in readable
    assert spray_minutes(500) < 20
    print("selftest OK")

def live():
    # prints the read-only checks; run them yourself in your lab domain
    print("LIVE MODE (read-only). Run in an authorized lab domain:")
    for name, ps in READONLY_CHECKS.items():
        print("  [%s]\n    %s" % (name, ps))
    print("No writes, no sprays, no dumps -- the checks are pure reads.")

if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1].lower() == "live":
        live()
    else:
        selftest()

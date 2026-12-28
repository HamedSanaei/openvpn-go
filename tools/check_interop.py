"""Require named live-peer results in one hardening job's go test -json log."""

import argparse
import json
from pathlib import Path
import sys


INTEROP = "github.com/hamedsanaei/openvpn-go/tests/interop"
TUN = "github.com/hamedsanaei/openvpn-go/integrations/tun"

# Keep the public qualification selector in tests/interop/README.md explicit.
# Other tests in the package need separate peers, profiles or lab opt-ins.
COMMUNITY = set("""
    TestControlOpenVPN26 TestDataOpenVPN26 TestDataIPv6OpenVPN26 TestDataRekeyOpenVPN26
    TestTLSAuthVariantsOpenVPN26 TestNegotiationPolicyOpenVPN26 TestNativeUDPFrameLimitInAuthenticatedMTU
    TestAES192GCMOpenVPN TestInteractiveAuthenticationOpenVPN TestExpiredTokenAndReauthentication
    TestDeferredTextAuthentication TestPullFiltersOpenVPN TestRekeyUsageOpenVPN TestOpenVPNMSSFix
    TestUDPFragmentAndStubOpenVPN TestProfileTLSPolicyOpenVPN TestSessionExpiryOpenVPN
    TestTunnelMetadataOpenVPN TestPushUpdateAuthenticatedRekeyAndDNS TestServerTrustAndExternalIdentity
    TestPinnedCertificateValidityOpenVPN TestDNSCapabilitiesOpenVPN
    TestNativeServerOpenVPN TestNativeServerOpenVPNRejectsUntrustedClient TestNativeServerOpenVPNAuth
    TestNativeServerOpenVPNClientPolicyDenial TestNativeServerOpenVPNProtectionAndCookies
    TestNativeServerOpenVPNPushConfiguration TestNativeServerOpenVPNAccountingAndDisconnect
    TestNativeServerOpenVPNMultiClientPoolAndRekey TestNativeServerOpenVPNUDPFloat
""".split())
ADAPTERS = {
    "TestNativeServerOpenVPNAdapter", "TestNativeServerGoClientRealAdapter",
    "TestNativeServerExampleExecutableAdapter",
}
for transport in ("udp4", "tcp4", "udp6", "tcp6"):
    ADAPTERS.add(f"TestNativeServerOpenVPNAdapter/{transport}")
    for tls in ("tls12", "tls13"):
        ADAPTERS.add(f"TestNativeServerGoClientRealAdapter/{transport}/{tls}")

LEGACY = {"TestLegacyCommunityAEADPolicy", "TestLegacyInteractiveAuthentication"}
OPEN_URL = "TestLegacyInteractiveAuthentication/open_url_management"
EPOCH = "TestCommunity27EpochPolicy"
REQUIRED = {
    "2.4.12": LEGACY,
    "2.5.11": LEGACY | {OPEN_URL},
    "2.6.22": COMMUNITY,
    "2.6.23": COMMUNITY | ADAPTERS,
    "2.7.9": COMMUNITY | ADAPTERS | {EPOCH},
    "tun": {"TestLinuxTUNPacketConn"},
    "xray": {"TestXrayEgressOpenVPN26"},
    "core": {"TestOpenVPN3Differential", "TestDNSCapabilitiesOpenVPN3"},
    "benchmark": {"TestComparativeBenchmark", "TestComparativeBenchmark/openvpn2",
                  "TestComparativeBenchmark/openvpn3", "TestComparativeBenchmark/go"},
}
EXPECTED_SKIP = {"2.4.12": OPEN_URL, "2.6.22": EPOCH, "2.6.23": EPOCH}


def check(suite, lines):
    package = TUN if suite == "tun" else INTEROP
    required = REQUIRED[suite]
    expected = dict.fromkeys(sorted(required), "pass")
    expected[""] = "pass"  # The package must finish, even after all named tests passed.
    if suite in EXPECTED_SKIP:
        expected[EXPECTED_SKIP[suite]] = "skip"

    results = {}
    for number, line in enumerate(lines, 1):
        event = json.loads(line)
        if not isinstance(event, dict):
            raise ValueError(f"line {number}: invalid Go test event")
        action = event.get("Action")
        if action not in ("pass", "fail", "skip"):
            continue
        if event.get("Package") != package:
            raise ValueError(f"line {number}: unexpected test package")
        name = event.get("Test", "")
        if not isinstance(name, str) or name in results:
            raise ValueError(f"line {number}: invalid or duplicate result for {name!r}")
        results[name] = action
        if action == "fail":
            raise ValueError(f"{name or package} failed")
        if action == "skip" and name.partition("/")[0] in required and expected.get(name) != "skip":
            raise ValueError(f"unexpected skip of {name}")

    for name, action in expected.items():
        if results.get(name) != action:
            raise ValueError(f"{name or package}: expected {action}, got {results.get(name, 'no result')}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", choices=REQUIRED)
    parser.add_argument("log", type=Path)
    args = parser.parse_args()
    try:
        with args.log.open(encoding="utf-8") as lines:
            check(args.suite, lines)
    except (OSError, ValueError) as exc:
        sys.exit(f"Interop evidence for {args.suite} failed: {exc}")
    print(f"Verified required test results for {args.suite}")


if __name__ == "__main__":
    main()

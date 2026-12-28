"""Regression tests for hardening's go test -json evidence checks."""

import json
import unittest

from check_interop import INTEROP, TUN, REQUIRED, check


def log(passes, skips=(), package=INTEROP):
    def event(action, **fields):
        return json.dumps({"Action": action, "Package": package, **fields})

    return [
        event("start"),
        *(event("skip", Test=name) for name in skips),
        *(event("pass", Test=name) for name in passes),
        event("pass"),
    ]


class InteropCheck(unittest.TestCase):
    def test_package_success_is_insufficient(self):
        test = "TestXrayEgressOpenVPN26"
        check("xray", log([test]))
        for lines in ([], log([]), log([], [test]), log([test])[:-1], log([test, test]),
                      log([test], package=TUN), log([test]) + ["{"]):
            with self.subTest(lines=lines), self.assertRaises(ValueError):
                check("xray", lines)

    def test_required_subtest_may_not_skip_or_fail(self):
        tests = ["TestOpenVPN3Differential", "TestDNSCapabilitiesOpenVPN3"]
        check("core", log(tests))
        with self.assertRaisesRegex(ValueError, "TestDNSCapabilitiesOpenVPN3"):
            check("core", log(tests[:1]))
        for action in ("skip", "fail"):
            lines = log(tests)
            lines.insert(1, json.dumps({"Action": action, "Package": INTEROP,
                                        "Test": "TestOpenVPN3Differential/wrong-ca/go"}))
            with self.subTest(action=action), self.assertRaises(ValueError):
                check("core", lines)
        with self.assertRaisesRegex(ValueError, "TestComparativeBenchmark/"):
            check("benchmark", log(["TestComparativeBenchmark"]))

    def test_only_24_skips_open_url(self):
        tests = ["TestLegacyCommunityAEADPolicy", "TestLegacyInteractiveAuthentication"]
        case = "TestLegacyInteractiveAuthentication/open_url_management"
        check("2.4.12", log(tests, [case]))
        check("2.5.11", log(tests + [case]))
        with self.assertRaisesRegex(ValueError, case):
            check("2.5.11", log(tests, [case]))
        with self.assertRaisesRegex(ValueError, "TestLegacyCommunityAEADPolicy"):
            check("2.4.12", log(tests[1:], [case]))

    def test_version_gated_epoch_and_adapter_coverage(self):
        epoch = "TestCommunity27EpochPolicy"
        adapter = "TestNativeServerOpenVPNAdapter"
        check("2.6.22", log(REQUIRED["2.6.22"], [epoch, adapter]))
        check("2.6.23", log(REQUIRED["2.6.23"], [epoch, "TestExternalProfile"]))
        check("2.7.9", log(REQUIRED["2.7.9"]))
        with self.assertRaisesRegex(ValueError, epoch):
            check("2.7.9", log(REQUIRED["2.7.9"] - {epoch}, [epoch]))
        for case in (adapter, adapter + "/udp6", "TestNativeServerGoClientRealAdapter/tcp6/tls13",
                     "TestNativeServerExampleExecutableAdapter"):
            with self.subTest(case=case), self.assertRaisesRegex(ValueError, case):
                check("2.6.23", log(REQUIRED["2.6.23"] - {case}, [epoch]))

    def test_real_tun_is_mandatory_in_its_own_package(self):
        test = "TestLinuxTUNPacketConn"
        check("tun", log([test], package=TUN))
        with self.assertRaisesRegex(ValueError, test):
            check("tun", log([], [test], package=TUN))


if __name__ == "__main__":
    unittest.main()

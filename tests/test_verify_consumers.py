"""Retired clients must not prevent verification of the remaining consumers."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

MODULE = Path(__file__).resolve().parents[1] / "scripts/verify_consumers.py"
spec = importlib.util.spec_from_file_location("verify_consumers", MODULE)
consumer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(consumer)


class ConsumerTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.repo = self.root / "profiles"
        self.output = self.root / "artifacts"
        (self.output / "Surge").mkdir(parents=True)
        (self.output / "Mihomo").mkdir()
        (self.output / "Mihomo/Test.mrs").write_bytes(b"fixture")
        (self.output / "Surge/Test.list").write_text("DOMAIN,example.test\n")
        (self.output / "manifest.json").write_text(json.dumps({"sets": {
            "Test": {"formats": ["list", "mrs"], "mrs_behavior": "domain"}
        }}))
        url = consumer.BASE + "Surge/Test.list"
        for relative in consumer.CANONICAL + consumer.GENERATED:
            path = self.repo / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            if relative.startswith("Egern/"):
                body = "rules:\n  - domain_set:\n      match: " + url + "\n"
            else:
                body = "rule-providers:\n  test:\n    url: " + consumer.BASE + "Mihomo/Test.mrs\n"
            path.write_text(body, encoding="utf-8")

    def test_active_clients_pass_without_retired_loon_or_egern_derivatives(self):
        count, failures = consumer.verify(self.repo, self.output, generated=True)
        self.assertEqual([], failures)
        self.assertEqual(7, count)
        self.assertFalse((self.repo / "Surge").exists())
        self.assertFalse((self.repo / "Loon").exists())
        self.assertFalse((self.repo / "Egern/AutoEgern.PO0SH.yaml").exists())
        self.assertFalse((self.repo / "Egern/AutoEgern.PO0GZ.yaml").exists())

    def test_missing_lite_is_still_an_error(self):
        (self.repo / "Egern/AutoEgernLite.yaml").unlink()
        _, failures = consumer.verify(self.repo, self.output)
        self.assertEqual(["Egern/AutoEgernLite.yaml: missing profile"], failures)

    def test_address_feeds_require_a_review_classification(self):
        (self.output / "Surge/Test.list").write_text("IP-CIDR,8.8.8.8/32,no-resolve\n")
        _, failures = consumer.verify(self.repo, self.output, generated=True)
        self.assertEqual(len(failures), 7)
        self.assertTrue(all("business IP review" in failure for failure in failures))

    def test_profile_override_and_external_hook_cannot_silently_skip_other_rules(self):
        profile = "Stash/AutoStash.yaml"
        target = self.repo / profile
        target.write_text(target.read_text() + "  separate:\n    url: https://other.invalid/example.list\n")
        checked, failures = consumer.verify(self.repo, self.output, profiles=(profile,),
                                           allow_external=lambda p, url, ctx: url.startswith("https://other.invalid/"))
        self.assertEqual((checked, failures), (1, []))
        target.write_text(target.read_text().replace("Mihomo/Test.mrs", "Surge/Test.list"))
        self.assertEqual(len(consumer.verify(self.repo, self.output, profiles=(profile,))[1]), 2)
        with self.assertRaises(ValueError):
            consumer.verify(self.repo, self.output, profiles=())

    def test_insecure_subscriptions_cannot_disappear_from_the_inventory(self):
        for relative in consumer.CANONICAL:
            profile = self.repo / relative
            profile.write_text(profile.read_text().replace("https://", "http://"))
        count, failures = consumer.verify(self.repo, self.output)
        self.assertEqual((count, len(failures)), (0, len(consumer.CANONICAL)))
        self.assertTrue(all("bypasses CustomRules" in failure for failure in failures))

    def test_generated_checks_remain_opt_in(self):
        (self.repo / "Mihomo/AutoMihomo.OpenWrt-Home.yaml").unlink()
        self.assertEqual([], consumer.verify(self.repo, self.output)[1])
        self.assertEqual(["Mihomo/AutoMihomo.OpenWrt-Home.yaml: missing profile"],
                         consumer.verify(self.repo, self.output, generated=True)[1])


if __name__ == "__main__":
    unittest.main()

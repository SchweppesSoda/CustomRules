"""PublicTracker uses a reviewed, independent exact-domain inventory."""

import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build_rules as b
import review_public_trackers as review
import verify_build as verifier


class PublicTrackerTests(unittest.TestCase):
    def setUp(self):
        self.catalog = b.load_toml(b.SOURCES / "catalog/public-tracker.toml")
        self.service = b.public_tracker_set(self.catalog)
        self.rules = self.service.rules

    def test_only_reviewed_exact_hosts_and_no_other_names(self):
        self.assertEqual(self.service.behavior, "domain")
        self.assertEqual(len(self.rules), 22)
        self.assertEqual({rule.kind for rule in self.rules}, {"DOMAIN"})
        index = b.ChinaDomainIndex(self.rules)
        for host in ("tracker.bittor.pw", "tracker.torrents.observer"):
            self.assertTrue(index.covers(b.Rule("DOMAIN", host)))
        for host in self.catalog["hosts"]:
            parent = host.split(".", 1)[1]
            for other in (parent, "www." + parent, "child." + host, host + ".net"):
                self.assertFalse(index.covers(b.Rule("DOMAIN", other)))
        for host in self.catalog["review"]["excluded"]:
            self.assertFalse(index.covers(b.Rule("DOMAIN", host)))

    def test_verifier_rejects_growth_even_when_syntax_is_valid(self):
        hosts = self.catalog["hosts"]
        for values in ([], hosts[:-1], hosts + ["tracker.zebra.net"], list(reversed(hosts))):
            with self.assertRaises(ValueError):
                b.public_tracker_set(dict(self.catalog, hosts=values))

    def test_even_a_refreshed_hash_cannot_admit_invalid_or_excluded_hosts(self):
        for invalid in ("tracker", "tracker.net", "tracker.foo.local", "tracker.test.123", "192.0.2.1",
                        "tracker.foo.net:80", "udp://tracker.foo.net/announce", "tracker.foo.net/path",
                        "tracker.foo.net?key=1", "*.foo.net", "+.tracker.foo.net", "tracker.*.net",
                        "suffix:tracker.foo.net", "tracker._foo.net", "tracker.-foo.net", "tracker.fOo.net",
                        "tracker.foo.net ", "tracker.foo.net.", "dht.foo.net", "tracker.é.net",
                        *self.catalog["review"]["excluded"]):
            digest = hashlib.sha256((invalid + "\n").encode()).hexdigest()
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                b.public_tracker_set(dict(self.catalog, hosts=[invalid], hosts_sha256=digest))

    def test_only_exact_v2fly_tracker_entries_with_public_announce_syntax(self):
        self.assertEqual(review.exact_trackers(
            "foo.net\nfull:tracker.foo.net # exact\n\n# Bootstrap Nodes\nfull:tracker.boot.net\n"
        ), {"tracker.foo.net"})
        with self.assertRaises(ValueError):
            review.exact_trackers("full:tracker.foo.net\n")
        self.assertEqual(review.announce_hosts(
            "udp://192.0.2.1:80/announce\nudp://[2001:db8::1]:80/announce\n"
            "https://tracker.foo.net:443/announce\n"
        ), {"tracker.foo.net": {("https", 443)}})
        for line in ("udp://example.org:80/scrape", "udp://example.org:80/announce?key=1",
                     "udp://user@example.org:80/announce", "ssh://example.org:80/announce"):
            with self.assertRaises(ValueError):
                review.announce_hosts(line)

    def test_reject_service_and_adblock_collisions(self):
        for existing in ("DOMAIN,tracker.bittor.pw", "DOMAIN-SUFFIX,bittor.pw",
                         "DOMAIN-KEYWORD,bittor", "DOMAIN-WILDCARD,*.bittor.pw"):
            with self.assertRaises(RuntimeError):
                verifier.verify_tracker_overlap(self.rules, "AdBlock", [existing])
        verifier.verify_tracker_overlap(self.rules, "PT", ["DOMAIN,bittor.pw", "DOMAIN-SUFFIX,child.bittor.pw"])

    def test_artifacts_carry_exact_payload_and_license(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            yaml = root / "Mihomo/PublicTracker.yaml"
            surge = root / "Surge/PublicTracker.list"
            notice = root / "reports/PublicTracker-LICENSE.txt"
            b.write_text(yaml, b.render_domain_yaml("PublicTracker", self.rules))
            b.write_text(surge, b.render_list("PublicTracker", self.rules, "domain"))
            b.write_text(notice, b.public_tracker_license())
            info = dict(behavior="domain", mrs_behavior="domain", formats=["list", "mrs", "yaml"])
            with self.assertRaises(RuntimeError):
                verifier.verify_public_tracker(root, info)
            # Presence check only. The full build compiles, decodes and loads the real MRS.
            (root / "Mihomo/PublicTracker.mrs").touch()
            self.assertEqual(verifier.verify_public_tracker(root, info), self.rules)
            for update in ({"mrs_behavior": "ipcidr"}, {"formats": ["list", "yaml"]}):
                with self.assertRaises(RuntimeError):
                    verifier.verify_public_tracker(root, dict(info, **update))
            for path, token, bad in ((yaml, "- tracker.", "- +.tracker."), (surge, "DOMAIN,", "DOMAIN-SUFFIX,"),
                                     (notice, "V2Ray", "deleted"), (surge, "V2Ray", "deleted"),
                                     (yaml, "V2Ray", "deleted")):
                original = path.read_text(encoding="utf-8")
                b.write_text(path, original.replace(token, bad))
                with self.subTest(token=token), self.assertRaises(RuntimeError):
                    verifier.verify_public_tracker(root, info)
                b.write_text(path, original)

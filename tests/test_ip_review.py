"""Advisory IP changes use the effective address space of both builds."""
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build_rules as builder


class IPReviewTests(unittest.TestCase):
    def compare(self, old, new):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name, inventory in (("before", old), ("after", new)):
                for key, entries in inventory.items():
                    path = root / name / "Surge" / (key + ".list")
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text("".join("IP-ASN,1234\n" if entry == "asn" else
                        f"IP-CIDR{'6' if ':' in entry else ''},{entry},no-resolve\n" for entry in entries))
            with contextlib.redirect_stdout(io.StringIO()) as log, patch.dict(
                    builder.os.environ, {"GITHUB_ACTIONS": "true"}):
                report = builder.report_baseline_changes(root / "after", root / "before" if old else None)
            review = report["ip_review"]
            summary = (root / "after/reports/Rule-Changes.md").read_text(encoding="utf-8")
            self.assertEqual(bool(review["changes"]), "::warning title=IP coverage::" in log.getvalue())
            self.assertEqual(bool(review["changes"]), "New IP coverage" in summary)
            self.assertEqual(review, json.loads((root / "after/reports/Rule-Changes.json").read_bytes())["ip_review"])
            return review

    def test_china_alone_expands_and_repartitioning_is_quiet(self):
        old = {"IP/China": ["192.0.2.0/25", "2001:db8::/125"],
               "IP/Google": ["192.0.2.0/24", "2001:db8::/126"],
               "IP/Proxy": ["192.0.2.248/29"]}
        new = dict(old, **{"IP/China": ["192.0.2.0/24", "2001:db8::/124"]})
        self.assertEqual(self.compare(old, new)["changes"], {
            "IP/Google": {"new_china_overlap": ["192.0.2.128/25"], "new_wide_prefixes": []},
            "IP/Proxy": {"new_china_overlap": ["192.0.2.248/29"], "new_wide_prefixes": []}})
        split = dict(new, **{"IP/Google": ["192.0.2.0/25", "192.0.2.128/25", "2001:db8::/126"]})
        self.assertEqual(self.compare(new, split)["changes"], {})

    def test_mixed_partition_additions_inside_and_outside_china(self):
        old = {"IP/China": ["192.0.2.0/24", "2001:db8::/48"]}
        service = "Address/Policy/Classical/Media"
        new = {**old, service: ["asn", "192.0.0.0/16", "2001:db8::/32", "198.18.0.0/15",
                                "198.51.0.0/17", "2001:db9::/33"],
               "IP/Private": ["10.0.0.0/8"], "Address/Classical/China": ["192.0.2.0/24"]}
        self.assertEqual(self.compare(old, new)["changes"], {service: {
            "new_china_overlap": ["192.0.2.0/24", "2001:db8::/48"],
            "new_wide_prefixes": ["192.0.0.0/16", "198.18.0.0/15", "2001:db8::/32"]}})
        split = {**new, service: ["198.18.0.0/16", "198.19.0.0/16"]}
        self.assertFalse(self.compare(new, split)["changes"])
        self.assertFalse(self.compare(new, new)["changes"])
        for baseline in ({}, {"IP/Other": ["192.0.2.0/24"]}):
            review = self.compare(baseline, new)
            self.assertFalse(review["baseline_available"])
            self.assertFalse(review["changes"])

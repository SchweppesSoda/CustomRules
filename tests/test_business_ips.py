"""Offline tests for the shared business network contract."""

from contextlib import redirect_stdout
import io
import urllib.error
from datetime import datetime, timedelta, timezone
from ipaddress import ip_network
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import check_business_ips as review
import verify_build as verify
from build_rules import Rule, SOURCES, parse_list_rules


class BusinessNetworks(unittest.TestCase):
    def test_literal_boundaries(self):
        policy = verify.business_policy()
        for name, spec in policy["services"].items():
            if "cidrs" not in spec:
                continue
            entries = [Rule("IP-CIDR6" if ":" in n else "IP-CIDR", n + ",no-resolve")
                       for n in spec["cidrs"]]
            verify.business_addresses(name, entries, spec)
            for bad in (Rule("IP-CIDR", "23.40.242.10/32,no-resolve"),
                        Rule("IP-ASN", "133865,no-resolve"),
                        Rule("IP-CIDR", "119.176.0.0/12,no-resolve"),
                        Rule("IP-CIDR6", "2001:db8::/32,no-resolve")):
                with self.subTest(name=name, bad=bad), self.assertRaises(RuntimeError):
                    verify.business_addresses(name, entries + [bad], spec)
            if entries:
                with self.assertRaises(RuntimeError):
                    verify.business_addresses(name, entries[1:], spec)
        with self.assertRaises(RuntimeError):
            verify.business_addresses("IP/GoogleFCM", [Rule("IP-CIDR", "8.8.8.0/24,no-resolve")],
                                      policy["services"]["IP/GoogleFCM"])

    def test_stash_no_implicit_network(self):
        policy = verify.business_policy()
        for path in policy["external"].values():
            rules = parse_list_rules(SOURCES.parent / path)
            self.assertEqual(len(rules), len(set(rules)))
            addresses = set(map(ip_network, verify.business_addresses(path, rules, {})))
            self.assertIn(ip_network("118.89.204.198/32"), addresses)
            self.assertEqual({str(n) for n in addresses if n.num_addresses > 1}, {"203.107.1.0/24"})
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.list"
            bad.write_text("IP-CIDR,118.89.204.198/23,no-resolve\n")
            with self.assertRaises(ValueError):
                verify.business_addresses("HTTPDNS", parse_list_rules(bad), {})

    def test_network_ownership_does_not_restore_product_or_region_overrides(self):
        policy = verify.business_policy()["services"]
        for name in ("iQIYIIntl", "Spotify", "BiliBili", "NetEaseMusic", "Youku"):
            self.assertEqual(policy["Classical/" + name]["cidrs"], [])
        self.assertEqual(set(policy["Classical/China"]["cidrs"]), {"119.28.28.28/32", "101.32.104.104/32"})

    def test_only_hard_findings_fail_routine_review_and_bulk_warnings_are_combined(self):
        groups = {"IP/Proxy": ({"bulk": True}, []), "IP/Service": ({"asns": [1]}, [])}
        rows = {name: dict(mode="bulk" if spec.get("bulk") else "RDAP",
                           cidrs=["192.0.2.0/24"], review={"192.0.2.0/24": ["route-gap"]})
                for name, (spec, _) in groups.items()}
        report = dict(groups=rows, summary=review.review_counts(rows))
        with redirect_stdout(io.StringIO()) as log:
            self.assertEqual(review.review_status(report, groups), 0)
            self.assertEqual(log.getvalue().count("::warning::"), 1)
            self.assertEqual(review.review_status(report, groups, strict=True), 1)
            groups["IP/Service"][0]["cidrs"] = ["192.0.2.0/24"]
            self.assertEqual(review.review_status(report, groups), 1)
            del groups["IP/Service"][0]["cidrs"]
            rows["IP/Service"]["review"]["192.0.2.0/24"] = ["missing-rdap"]
            self.assertEqual(review.review_status(report, groups), 1)

    def test_registry_retries_once_except_for_rate_limits(self):
        url = "https://registry.invalid/"
        for error, attempts in [(TimeoutError(), 2), (urllib.error.HTTPError(url, 429, "", {}, None), 1)]:
            with patch.object(review, "urlopen", side_effect=error) as fetch, patch.object(review.time, "sleep"):
                with self.assertRaises(OSError):
                    review.download(url)
                self.assertEqual(fetch.call_count, attempts)

    def test_nested_ranges_distinguish_families_and_gaps(self):
        parent, child, sibling, v6 = map(ip_network, [
            "192.0.2.0/24", "192.0.2.1/32", "192.0.2.128/25", "2001:db8::/32"])
        targets = review.Overlaps([parent, child, sibling, v6])
        self.assertEqual(set(targets.hits(4, *review.span(child))), {parent, child})
        self.assertEqual(set(targets.hits(4, *review.span(sibling))), {parent, sibling})
        self.assertEqual(list(targets.hits(6, *review.span(v6))), [v6])
        half = review.span(ip_network("192.0.2.0/25"))
        self.assertFalse(review.covered(parent, [half, review.span(child)]))
        self.assertTrue(review.covered(parent, [review.span(sibling), half]))
        incomplete = review.route_summary(parent, [(*half, "1", 20)])
        self.assertFalse(incomplete["routed"])
        self.assertEqual(incomplete["route_gaps"], [str(sibling)])
        self.assertEqual(review.route_summary(v6, [])["route_gaps"], [str(v6)])
        self.assertEqual(review.route_summary(child, [(*half, "1", 20)])["origin_examples"],
                         {"1": "192.0.2.0/25"})

    def test_count_active_and_input_findings_without_double_counting(self):
        one, two, three = "192.0.2.0/25", "192.0.2.128/25", "192.0.2.0/24"
        rows = {
            "IP/Test": dict(mode="RDAP", cidrs=[one], review={one: ["route-gap"]}),
            "IP/Proxy": dict(mode="bulk", cidrs=[one, two], review={one: ["route-gap"]}),
            "Proxy-source/test": dict(mode="bulk", cidrs=[one, three],
                                      review={one: ["route-gap"], three: ["unexpected-origin"]}),
        }
        self.assertEqual(review.review_counts(rows),
                         dict(active_distinct=2, active_review=1, rdap_review=1,
                              component_review=2, review_distinct=2))

    def test_closest_cover_children_and_multiple_origins(self):
        net = ip_network("118.26.32.0/23")
        data = [(*review.span(ip_network("118.26.0.0/16")), "999", 20), (*review.span(net), "133865", 20)]
        expected = verify.business_policy()["services"]["Classical/iQIYI"]
        row = dict(cidr=str(net), allocated=True, rdap=dict(name="IQIYI-CN", registrants=["ORG-BIST1-AP"]))
        row.update(review.route_summary(net, data))
        self.assertFalse(review.classify(row, expected))
        for bad in [dict(rdap=None), dict(exact=False), dict(routed=False), dict(allocated=False),
                    dict(rdap=dict(name="IQIYI-CN", registrants=[])), dict(origins=["133865", "999"])]:
            self.assertTrue(review.classify(row | bad, expected))
        children = [(*review.span(ip_network(f"118.26.32.{i}/32")), "133865", 20) for i in range(60)]
        children.append((*review.span(ip_network("118.26.33.1/32")), "999", 20))
        mixed = review.route_summary(net, data + children)
        self.assertEqual(mixed["children"], 61)
        self.assertIn("unexpected-origin", review.classify(row | mixed, expected))

    def test_full_deaggregation_ignores_shadowed_parent_but_keeps_ties(self):
        self.assertEqual(review.origin_id("{36040}"), "36040")
        self.assertEqual(review.origin_id("{36040,64701}"), "{36040,64701}")
        target = ip_network("2001:b28:f23c::/47")
        first, second = target.subnets()
        data = [(*review.span(ip_network("2001:b28::/32")), "31500", 100),
                (*review.span(first), "44907", 347), (*review.span(second), "59930", 347)]
        row = review.route_summary(target, data)
        self.assertEqual(row["origins"], ["44907", "59930"])
        self.assertTrue(row["routed"])
        self.assertFalse(row["exact"])
        data.append((*review.span(first), "999", 1))
        self.assertEqual(review.route_summary(target, data)["peak_peers"]["999"], 1)
        adjacent = [(*review.span(first), "1", 10), (*review.span(second), "1", 30)]
        self.assertEqual(review.route_summary(target, adjacent)["origin_examples"], {"1": str(second)})

    def test_registry_partial_answer_and_missing_evidence(self):
        net = ip_network("118.26.32.0/23")
        with patch.object(review, "download", return_value=b'{"objectClassName":"ip network","startAddress":"118.26.32.0","endAddress":"118.26.32.255"}'):
            with self.assertRaises(ValueError):
                review.lookup(net, "apnic")
        self.assertFalse(review.fresh(datetime.now(timezone.utc) - timedelta(hours=25), 24))
        with tempfile.TemporaryDirectory() as tmp, patch.object(review, "download") as download:
            self.assertFalse(review.registrations(Path(tmp), {net}, {net: [(0, 1, "apnic", "")]}, True))
            download.assert_not_called()

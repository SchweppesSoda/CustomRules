from pathlib import Path
from contextlib import redirect_stdout
import io
import hashlib
import json
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import build_rules as build
import publish_build
import verify_build


class PolicyAggregateTests(unittest.TestCase):
    def contract(self, members):
        return {'schema': 1, 'aggregates': {'Policy/GlobalTV': {
            'policy': 'Global TV', 'members': members}}}

    def test_literal_union_preserves_exact_suffix_keywords_and_flags(self):
        r = build.Rule
        exact = r('DOMAIN', 'video.example.com')
        suffix = r('DOMAIN-SUFFIX', 'example.com')
        keyword = r('DOMAIN-KEYWORD', 'video')
        ip = r('IP-CIDR', '192.0.2.0/24,no-resolve')
        sets = {'A': build.RuleSet([exact, suffix], 'domain'),
                'B': build.RuleSet([exact, keyword, ip], 'classical')}
        build.add_policy_aggregates(sets, self.contract(['A', 'B']))
        merged = sets['Policy/GlobalTV']
        self.assertEqual(merged.rules, [exact, suffix, keyword, ip])
        self.assertEqual(merged.behavior, 'classical')
        self.assertEqual(sets['A'].rules, [exact, suffix])

    def test_pure_domain_and_ip_can_use_mrs_without_losing_rules(self):
        for kind, value, behavior in [('DOMAIN', 'a.example', 'domain'),
                                      ('IP-CIDR', '192.0.2.0/24', 'ipcidr')]:
            with self.subTest(behavior=behavior):
                sets = {name: build.RuleSet([build.Rule(kind, value)], 'ipcidr' if kind=='IP-CIDR' else 'classical')
                        for name in ('A', 'B')}
                build.add_policy_aggregates(sets, self.contract(['A', 'B']))
                self.assertEqual(sets['Policy/GlobalTV'].behavior, behavior)
                self.assertEqual(len(sets['Policy/GlobalTV'].rules), 1)

    def test_classical_ip_options_are_not_coerced_to_ipcidr(self):
        rule = build.Rule('IP-CIDR', '192.0.2.0/24,no-resolve')
        sets = {name: build.RuleSet([rule], 'classical') for name in ('A', 'B')}
        build.add_policy_aggregates(sets, self.contract(['A', 'B']))
        self.assertEqual(sets['Policy/GlobalTV'].behavior, 'classical')
        self.assertEqual(sets['Policy/GlobalTV'].rules, [rule])

    def test_bad_member_contracts_fail_before_mutation(self):
        for members in [['A', 'A'], ['A', 'missing'], ['A'], ['A', 'Policy/Other']]:
            sets = {'A': build.RuleSet([build.Rule('DOMAIN', 'a.example')], 'domain')}
            with self.subTest(members=members), self.assertRaises(ValueError):
                build.add_policy_aggregates(sets, self.contract(members))
            self.assertEqual(list(sets), ['A'])
        sets['B'] = build.RuleSet([build.Rule('DOMAIN', 'b.example')], 'domain')
        contract = self.contract(['A', 'B'])
        contract['aggregates']['Policy/Bad'] = {'policy': 'Other', 'members': ['A', 'missing']}
        with self.assertRaises(ValueError):
            build.add_policy_aggregates(sets, contract)
        self.assertEqual(set(sets), {'A', 'B'})

    def test_validator_rejects_dropped_or_added_rules_and_wrong_members(self):
        r = build.Rule
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sets = {'A': build.RuleSet([r('DOMAIN', 'a.example')], 'domain'),
                    'B': build.RuleSet([r('DOMAIN-KEYWORD', 'video')], 'classical')}
            contract = self.contract(['A', 'B'])
            metadata = build.add_policy_aggregates(sets, contract)
            manifest = {'sets': {name: {'behavior': rules.behavior}
                                 for name, rules in sets.items()}}
            manifest['sets']['Policy/GlobalTV']['aggregation'] = metadata['Policy/GlobalTV']
            for name, rules in sets.items():
                build.write_text(root/'Surge'/f'{name}.list', build.render_list(name, rules.rules, rules.behavior))
            with patch.object(verify_build, 'load_toml', return_value=contract):
                verify_build.verify_policy_aggregates(root, manifest)
                for changed in [[r('DOMAIN', 'a.example')],
                                sets['Policy/GlobalTV'].rules + [r('DOMAIN', 'new.example')]]:
                    build.write_text(root/'Surge/Policy/GlobalTV.list', build.render_list('Fixture', changed))
                    with self.assertRaisesRegex(RuntimeError, 'literal member union'):
                        verify_build.verify_policy_aggregates(root, manifest)
                manifest['sets']['Policy/GlobalTV']['aggregation']['members'] = ['A']
                with self.assertRaisesRegex(RuntimeError, 'membership mismatch'):
                    verify_build.verify_policy_aggregates(root, manifest)

    def test_retire_review_lists_and_owned_report_only(self):
        retired = {"Classical/Special", "Classical/DirectCompatibility"}
        config = build.load_toml(build.SOURCES / "upstreams.toml")
        self.assertTrue(retired.isdisjoint(config["sets"]))
        self.assertFalse(any(url.endswith("/Special.list")
                             for entry in config["sets"].values() for url in entry.get("urls", [])))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            old, new = root / "old", root / "new"
            keep = {"PT", "Classical/PTDownload", "WiFiCalling"}
            for tree, names in [(old, keep | retired), (new, keep)]:
                manifest = {"sets": {k: {"formats": ["yaml", "list"]} for k in names}}
                build.write_text(tree / "manifest.json", json.dumps(manifest))
                for relative in publish_build.artifact_paths(tree / "manifest.json"):
                    build.write_text(tree / relative, "fixture")
                build.write_text(tree / "SOURCES.json", "{}")
                build.write_text(tree / "SHA256SUMS", "")
            extra = old / "reports/other.txt"
            build.write_text(extra, "unrelated")
            report = old / "reports/Special-Review.json"
            build.write_text(report, "local-change")
            digest = hashlib.sha256(b"previously-published").hexdigest()
            build.write_text(old / "SHA256SUMS", f"{digest}  reports/Special-Review.json\n")
            with patch.object(sys, "argv", ["publish_build.py", "--build", str(new),
                                            "--publish", str(old)]), redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(RuntimeError, "checksum"):
                    publish_build.main()
                self.assertEqual(report.read_text(), "local-change")
                self.assertTrue((old / "Surge/Classical/Special.list").exists())
                report.write_bytes(b"previously-published")
                publish_build.main()
                publish_build.main()  # Reapplying the candidate has no additional deletions.
            for name in retired:
                self.assertFalse((old / f"Surge/{name}.list").exists())
                self.assertFalse((old / f"Mihomo/{name}.yaml").exists())
            self.assertFalse(report.exists())
            self.assertEqual(extra.read_text(), "unrelated")
            for relative in publish_build.artifact_paths(new / "manifest.json"):
                self.assertEqual((old / relative).read_bytes(), (new / relative).read_bytes())

    def test_retired_aggregate_publication_preserves_shared_and_member_exports(self):
        retired = 'Policy/Classical/AISuite'
        retained = {
            'Classical/OpenAI': {'formats': ['yaml', 'list']},
            'Policy/Classical/AppleTV': {'formats': ['yaml', 'list', 'mrs']},
        }
        old_manifest = {'sets': {**retained, retired: {'formats': ['yaml', 'list', 'mrs']}}}
        new_manifest = {'sets': retained}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            candidate, published = root / 'build', root / 'published'
            candidate.mkdir()
            published.mkdir()
            (published / 'manifest.json').write_text(json.dumps(old_manifest), encoding='utf-8')
            (candidate / 'manifest.json').write_text(json.dumps(new_manifest), encoding='utf-8')
            for name in ('SOURCES.json', 'SHA256SUMS'):
                (candidate / name).write_text('fixture\n', encoding='utf-8')
            old_owned = publish_build.artifact_paths(published / 'manifest.json')
            new_owned = publish_build.artifact_paths(candidate / 'manifest.json')
            for relative in old_owned:
                path = published / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b'shared rules\n')
            for relative in new_owned:
                path = candidate / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b'shared rules\n')
            extra = published / 'Stash/Rules/HTTPDNS.Loon-Extra.list'
            extra.parent.mkdir(parents=True)
            extra.write_bytes(b'Stash supplement\n')
            with patch.object(sys, 'argv', ['publish_build.py', '--build', str(candidate),
                                           '--publish', str(published)]), redirect_stdout(io.StringIO()):
                publish_build.main()
            for relative in old_owned - new_owned:
                self.assertFalse((published / relative).exists())
            for relative in new_owned:
                self.assertEqual((published / relative).read_bytes(), b'shared rules\n')
            self.assertEqual(extra.read_bytes(), b'Stash supplement\n')
            self.assertNotIn(retired, json.loads((published / 'manifest.json').read_text())['sets'])


if __name__ == '__main__':
    unittest.main()

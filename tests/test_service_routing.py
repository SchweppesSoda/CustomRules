"""Regression contracts for service providers and their routing boundaries."""
import json
import re
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build_rules as b
import verify_build


def rule(token):
    return b.Rule(*token.split(",", 1))


class SourceProjectionTests(unittest.TestCase):
    def test_reviewed_supplements_reject_broad_or_ambiguous_matches(self):
        for line in ("DOMAIN-KEYWORD,qiyi", "DOMAIN-KEYWORD,openai", "USER-AGENT,*bili*",
                     "PROCESS-NAME,OneDrive*", "IP-CIDR,101.224.0.0/13,no-resolve",
                     "IP-CIDR,203.0.113.1/32", "IP-CIDR,203.0.113.1/32,no-resolve",
                     "DOMAIN,first.test\nDOMAIN,second.test", "IP-ASN,20473,no-resolve"):
            with self.subTest(line=line), self.assertRaises(ValueError):
                b.reviewed_supplement("Classical/Test", [line])
        self.assertEqual(b.reviewed_supplement("Classical/OpenAI", ["DOMAIN-KEYWORD,openai"]),
                         [rule("DOMAIN-KEYWORD,openai")])

    def test_network_catalog_selects_known_prefixes_and_bounds_local_additions(self):
        sets = {"IP/Parent": b.RuleSet([rule("IP-CIDR,192.0.2.0/24"),
                                       rule("IP-CIDR,198.51.100.0/24")], "ipcidr"),
                "Mixed": b.RuleSet([rule("DOMAIN,service.test")], "classical")}
        select = {"select_from": "IP/Parent", "cidrs": ["192.0.2.0/24"]}
        specs = {"Mixed": {"parser": "composed"}}
        b.apply_business_addresses(sets, specs, {"IP/Child": select,
                                    "Mixed": {"local": True, "cidrs": ["192.0.2.1/32"]}})
        self.assertEqual(sets["IP/Child"].rules, sets["IP/Parent"].rules[:1])
        self.assertEqual(sets["Mixed"].rules[-1], rule("IP-CIDR,192.0.2.1/32,no-resolve"))
        for prefixes in ([], ["192.0.2.1/24"], ["192.0.2.0/25"], ["192.0.2.0/24"] * 2):
            with self.assertRaises(ValueError):
                b.apply_business_addresses(sets, specs, {"Other": dict(select, cidrs=prefixes)})
        for name, spec in (("IP/Child", select), ("Mixed", {"local": True, "cidrs": ["10.0.0.0/8"]})):
            with self.assertRaises(ValueError):
                b.apply_business_addresses(sets, specs, {name: spec})

    def test_mixed_source_contributes_only_service_ips(self):
        fetcher = Mock()
        spec = {"behavior": "classical", "parser": "classical-cidrs", "urls": ["fixture"]}
        fetcher.text.return_value = "DOMAIN-KEYWORD,steamstore\nIP-CIDR,192.0.2.0/24\n"
        result, _ = b.build_upstream_set("Steam", spec, "", fetcher)
        self.assertEqual(result.rules, [rule("IP-CIDR,192.0.2.0/24,no-resolve")])
        for body in ("DOMAIN,other.test", "IP-CIDR,192.0.2.0/24,other"):
            fetcher.text.return_value = body
            with self.assertRaises(ValueError):
                b.build_upstream_set("Steam", spec, "", fetcher)

    def test_service_sources_and_retirement(self):
        specs = b.load_toml(b.SOURCES / "upstreams.toml")["sets"]
        for name in ("YouTubeMusic", "Classical/YouTubeMusic"):
            self.assertNotIn(name, specs)
        self.assertIn("iQIYIIntl", b.load_toml(b.SOURCES / "policy-aggregates.toml")
                      ["aggregates"]["Policy/AsianTV"]["members"])
        self.assertEqual(specs["Classical/BiliBili"]["include_sets"], ["BiliBili"])
        self.assertEqual(specs["Classical/BiliBili"]["parser"], "composed")
        self.assertEqual(specs["Classical/China"]["include_sets"], ["China"])
        domestic = specs["Classical/China"]["supplement"]
        self.assertIn("USER-AGENT,MicroMessenger*", domestic)
        self.assertTrue(all(r.startswith("USER-AGENT,") for r in domestic))
        self.assertFalse(any(r.startswith("IP-") for spec in specs.values() for r in spec.get("supplement", [])))
        self.assertEqual(specs["Classical/TencentVideo"]["include_sets"], ["Classical/TencentVideoYaml"])
        self.assertEqual(specs["Classical/NetEaseMusic"]["include_sets"], ["Classical/NetEaseMusicYaml"])
        for name, spec in specs.items():
            if spec["parser"] == "composed":
                output, _ = b.build_upstream_set(name, spec, "", None)
                self.assertEqual([r.classical for r in output.rules], spec.get("supplement", []))

    def test_stash_httpdns_text_rules_are_policy_neutral(self):
        path = b.ROOT / "Stash/Rules/HTTPDNS.Block.list"
        rules = b.parse_full_classical_list(path.read_text(), path.name)
        self.assertEqual(len(rules), 64)
        self.assertEqual(sum(r.kind in b.DOMAIN_TYPES for r in rules), 22)
        addresses = {r.value for r in rules if r.kind in b.IP_TYPES}
        self.assertEqual(len(addresses), 42)
        self.assertTrue(all(value.endswith(",no-resolve") for value in addresses))
        self.assertTrue({"119.29.29.98/32,no-resolve", "119.29.29.99/32,no-resolve"} <= addresses)
        self.assertIn(rule("DOMAIN,httpdns.music.163.com"), rules)

    def test_independent_ad_module_keeps_path_boundaries(self):
        path = b.ROOT / "Egern/Modules/AdvertisingLite.yaml"
        body = path.read_text(encoding="utf-8")
        patterns = [re.compile(json.loads(value)) for value in re.findall(r"^  - match: (.+)$", body, re.M)]
        for url in ("https://api.douban.com/v2/app_ads/splash?x=1",
                    "https://t-dsp.pinduoduo.com/dspcb/i/mrk_union",
                    "https://cloud.189.cn/include/splash/",
                    "https://bbs-api.miyoushe.com/apihub/api/getAppSplash",
                    "https://api.taou.com/sdk/global/splash_ad"):
            self.assertTrue(any(m.search(url) for m in patterns), url)
        for url in ("https://api.douban.com/v2/app_ads/splashing", "https://intl.iqiyi.com/video/play",
                    "https://mbank5.jsbchina.cn:443/account", "https://cdn.wup.huya.com/launch/queryHttpDns",
                    "https://app.ceair.com/customize/security/update",
                    "https://api.douban.com.invalid/v2/app_ads/splash", "https://images.pinduoduo.com/item"):
            self.assertFalse(any(m.search(url) for m in patterns), url)


class BankingTests(unittest.TestCase):
    def test_banking_region_owns_all_reviewed_hk_domains_and_preserves_macau(self):
        union, regions, _ = b.build_catalog(
            b.SOURCES / "catalog/banking.toml", "", Mock(),
            {"bank", "digital-bank", "cross-border-account", "licensed-fintech"},
            set(b.REGIONS), b.REQUIRED_BANKING_IDS,
        )
        b.validate_region_exclusivity(regions)
        self.assertEqual(set(union), set().union(*regions.values()))
        hk = regions["HongKongMacau"]
        for domain in ("hsbc.hk", "hsbc.com.hk", "bank.za.group", "citibank.com.hk",
                       "hangseng.com.hk", "standardchartered.com.hk", "dbs.com.hk",
                       "icbc.com.mo", "bnu.com.mo", "bocmacau.com",
                       "alipay.hk", "alipayhk.com", "tapngo.com.hk", "wechatpay.com.hk",
                       "octopus.com.hk", "macaupass.com"):
            self.assertIn(b.Rule("DOMAIN-SUFFIX", domain), hk)
        for domain in ("sc.com", "hsbc.com", "dbs.com", "citi.com", "standardchartered.com"):
            self.assertIn(b.Rule("DOMAIN-SUFFIX", domain), regions["Global"])
        hk_index = b.ChinaDomainIndex(hk)
        self.assertTrue(hk_index.covers(rule("DOMAIN,payme.hsbc.com.hk")))
        for host in ("cn.sc.com", "www.alipay.com", "pay.weixin.qq.com", "wechat.com"):
            self.assertFalse(hk_index.covers(b.Rule("DOMAIN", host)))
        hk.append(rule("DOMAIN,cn.sc.com"))
        with self.assertRaises(ValueError):
            b.validate_region_exclusivity(regions)


class LocalServiceTests(unittest.TestCase):
    def setUp(self):
        self.pt = b.load_toml(b.SOURCES / "catalog/pt.toml")
        self.mcc = b.load_toml(b.SOURCES / "catalog/epdg.toml")
        self.sets = b.local_service_sets(self.pt, self.mcc)

    def test_site_subdomains_and_exact_local_processes_are_independent(self):
        sites = self.sets["PT"]
        self.assertEqual(sites.behavior, "domain")
        self.assertGreaterEqual(len(sites.rules), 25)
        index = b.ChinaDomainIndex(sites.rules)
        for host in ("m-team.cc", "tracker.hdsky.me", "ourbits.club"):
            self.assertTrue(index.covers(b.Rule("DOMAIN", host)))
        self.assertFalse(index.covers(b.Rule("DOMAIN", "tracker.example.net")))
        local = self.sets["Classical/PTDownload"]
        self.assertEqual(local.behavior, "classical")
        self.assertEqual({r.kind for r in local.rules}, {"PROCESS-NAME"})
        self.assertTrue({"qbittorrent", "qbittorrent.exe", "qbittorrent-nox", "Transmission",
                         "uTorrent", "WebTorrent", "WebTorrent Helper", "deluged"} <=
                        {r.value for r in local.rules})
        for invalid in ("*.exe", "aria2c", "aria2c.exe", "python", "dl,Proxy", "/usr/bin/qbt"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                b.local_service_sets(dict(self.pt, processes=[invalid]), self.mcc)

    def test_operator_identifiers_do_not_route_unrelated_3gpp_hosts(self):
        wifi = self.sets["WiFiCalling"]
        self.assertEqual(wifi.behavior, "domain")
        self.assertEqual({r.kind for r in wifi.rules}, {"DOMAIN"})
        index = b.ChinaDomainIndex(wifi.rules)
        for mcc in ("460", "461"):
            self.assertFalse(index.overlaps(b.Rule("DOMAIN-SUFFIX", f"mcc{mcc}.pub.3gppnetwork.org")))
            with self.assertRaisesRegex(ValueError, "Mainland MCC"):
                b.local_service_sets(self.pt, {"networks": {mcc: "001 777"}})
        for network in ("mnc000.mcc454", "mnc001.mcc455", "mnc001.mcc234", "mnc260.mcc310"):
            gateway = f"epdg.epc.{network}.pub.3gppnetwork.org"
            self.assertTrue(index.covers(b.Rule("DOMAIN", gateway)))
            for other in ("child." + gateway, gateway.replace("epdg.epc", "ims"),
                          gateway.replace("epdg.epc", "emergency.epdg.epc"), gateway + ".example"):
                self.assertFalse(index.covers(b.Rule("DOMAIN", other)))
        for invalid in ({"454": "01"}, {"*": "001"}, {"454": "001 001"}, {"454": "*"}):
            with self.assertRaises(ValueError):
                b.local_service_sets(self.pt, {"networks": invalid})

    def test_shared_windows_updates_keep_their_owner_without_moving_all_xbox(self):
        config = b.load_toml(b.SOURCES / "upstreams.toml")["sets"]["GameDownloadCN"]
        shared = ["dl.delivery.mp.microsoft.com", "tlu.dl.delivery.mp.microsoft.com"]
        xbox = ["assets1.xboxlive.cn", "assets2.xboxlive.cn"]
        fetcher = Mock()
        fetcher.text.return_value = "\n".join(shared + xbox + ["other.example"])
        game, _ = b.build_upstream_set("GameDownloadCN", config, "", fetcher)
        self.assertCountEqual(game.rules, [b.Rule("DOMAIN", h) for h in xbox + ["other.example"]])
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path = root / "Surge/GameDownloadCN.list"
            original = b.render_list("GameDownloadCN", game.rules)
            ms = root / "Surge/MicrosoftCN.list"
            b.write_text(ms, "DOMAIN-SUFFIX,xboxlive.cn\nDOMAIN-SUFFIX,dl.delivery.mp.microsoft.com\n")
            b.write_text(path, original)
            verify_build.verify_game_downloads(root)
            for token in ("DOMAIN-SUFFIX,xboxlive.cn", "DOMAIN-SUFFIX,microsoft.com",
                          "DOMAIN,other.dl.delivery.mp.microsoft.com"):
                b.write_text(path, original + token + "\n")
                with self.assertRaises(RuntimeError):
                    verify_build.verify_game_downloads(root)
            b.write_text(path, original)
            b.write_text(ms, "DOMAIN-SUFFIX,xboxlive.cn\n")
            with self.assertRaises(RuntimeError):
                verify_build.verify_game_downloads(root)

    def test_verifier_rejects_unreviewed_services_and_broad_captcha(self):
        config = b.load_toml(b.SOURCES / "upstreams.toml")["google_review"]
        self.assertEqual(config["proxy_hosts"], ["recaptcha.net", "www.recaptcha.net"])
        manifest = {"sets": {}}
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name, source in self.sets.items():
                b.write_text(root / f"Surge/{name}.list", b.render_list(name, source.rules))
                domain = source.behavior == "domain"
                manifest["sets"][name] = dict(behavior=source.behavior,
                                              formats=["mrs"] if domain else ["yaml"],
                                              mrs_behavior="domain" if domain else None)
            b.write_text(root / "Surge/ProxyGlobal.list", "DOMAIN,recaptcha.net\nDOMAIN,www.recaptcha.net\n")
            verify_build.verify_local_services(root, manifest)
            for name, extra in (("PT", "DOMAIN-KEYWORD,tracker"), ("Classical/PTDownload", "DOMAIN,peer.example"),
                                ("WiFiCalling", "DOMAIN-SUFFIX,3gppnetwork.org"),
                                ("ProxyGlobal", "DOMAIN-SUFFIX,recaptcha.net")):
                target = root / f"Surge/{name}.list"
                original = target.read_text()
                b.write_text(target, original + extra + "\n")
                with self.subTest(name=name), self.assertRaises(RuntimeError):
                    verify_build.verify_local_services(root, manifest)
                b.write_text(target, original)


class GitHubActionsTests(unittest.TestCase):
    def setUp(self):
        self.config = b.load_toml(b.SOURCES / "upstreams.toml")["sets"]
        self.hosts = b.github_actions_domains(self.config["GitHub"]["actions_blob_ranges"])

    def test_exact_inventory_survives_upstream_removal_or_reappearance(self):
        self.assertEqual(len(self.hosts), 140)
        self.assertEqual(self.config["Classical/GitHub"]["include_sets"], ["GitHub"])
        for old in ([], self.hosts[:20], self.hosts):
            fetcher = Mock()
            fetcher.text.return_value = "\n".join(["+.github.com", *(r.value for r in old)])
            merged, _ = b.build_upstream_set("GitHub", self.config["GitHub"], "", fetcher)
            self.assertCountEqual(merged.rules, [*self.hosts, rule("DOMAIN-SUFFIX,github.com")])
        for number in (0, 19, 30, 49, 100, 199):
            self.assertIn(rule(f"DOMAIN,productionresultssa{number}.blob.core.windows.net"), self.hosts)
        index = b.ChinaDomainIndex(merged.rules)
        for prefix in ("productionresultssa20", "productionresultssa29", "productionresultssa50",
                       "productionresultssa99", "productionresultssa200", "productionresultssa00",
                       "other.productionresultssa0", "unrelated"):
            self.assertFalse(index.overlaps(rule(f"DOMAIN,{prefix}.blob.core.windows.net")))

    def test_verifier_rejects_missing_and_broad_storage_rules_in_both_exports(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in ("GitHub", "Classical/GitHub"):
                b.write_text(root / f"Surge/{name}.list", b.render_list(name, self.hosts))
            verify_build.verify_github_actions(root)
            for name in ("GitHub", "Classical/GitHub"):
                path = root / f"Surge/{name}.list"
                for changed in (self.hosts[1:], [*self.hosts, rule("DOMAIN-SUFFIX,blob.core.windows.net")],
                                [*self.hosts, rule("DOMAIN-KEYWORD,productionresultssa")],
                                [*self.hosts, rule("DOMAIN,productionresultssa20.blob.core.windows.net")]):
                    b.write_text(path, b.render_list(name, changed))
                    with self.assertRaisesRegex(RuntimeError, "exact Actions storage"):
                        verify_build.verify_github_actions(root)
                b.write_text(path, b.render_list(name, self.hosts))

    def test_ranges_must_be_ordered_nonempty_and_disjoint(self):
        for ranges in ([], [[-1, 5]], [[5, 3]], [[0, 19], [19, 29]], [[False, 5]]):
            with self.subTest(ranges=ranges), self.assertRaises(ValueError):
                b.github_actions_domains(ranges)


class ServiceCoverageTests(unittest.TestCase):
    def setUp(self):
        self.services = {name: [] for name in b.SERVICE_SOURCES}
        self.services.update({
            "China": [rule("DOMAIN-SUFFIX,example.cn")],
            "GeolocationCN": [rule("DOMAIN-SUFFIX,sub.example.cn"), rule("DOMAIN,www.example.cn")],
            "AIGlobal": [rule("DOMAIN,ai.example")],
            "AppleIntelligence": [rule("DOMAIN,relay.example")],
            "GoogleGlobal": [rule("DOMAIN,mtalk.google.com")],
            "GoogleFCM": [rule("DOMAIN,mtalk.google.com")],
            "Google": [rule("DOMAIN,mtalk.google.com"), rule("DOMAIN,uncovered.example")],
        })
        self.services["AI"] = self.services["AIGlobal"] + self.services["AppleIntelligence"]

    def test_mcc460_requires_china_suffix_and_verified_service_report(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.services["China"].append(rule("DOMAIN-SUFFIX,mcc460.pub.3gppnetwork.org"))
            for name, entries in self.services.items():
                b.write_text(root / f"Surge/{name}.list", "\n".join(r.classical for r in entries))
            report = root / "reports/Service-Coverage.json"
            b.write_text(report, json.dumps(b.check_service_coverage(self.services)))
            verify_build.verify_service_reviews(root)
            b.write_text(report, "{}")
            with self.assertRaisesRegex(RuntimeError, "Service coverage"):
                verify_build.verify_service_reviews(root)
            b.write_text(root / "Surge/China.list", "DOMAIN-SUFFIX,example.cn\n")
            with self.assertRaisesRegex(RuntimeError, "MCC 460"):
                verify_build.verify_service_reviews(root)

    def test_parent_suffix_covers_geo_and_google_residual_is_advisory(self):
        self.services["Classical/ProxyGFWlist"] = [rule("DOMAIN-SUFFIX,uncovered.example")]
        report = b.check_service_coverage(self.services)
        self.assertEqual(report["geolocation_cn_covered"], 2)
        self.assertEqual(report["google_uncovered"], ["DOMAIN,uncovered.example"])
        self.assertEqual(report["google_residual_covered_by_proxy_gfwlist"], ["DOMAIN,uncovered.example"])
        self.services["China"] = [rule("DOMAIN,sub.example.cn"), rule("DOMAIN,www.example.cn")]
        with self.assertRaisesRegex(ValueError, "GeolocationCN"):
            b.check_service_coverage(self.services)

    def test_ai_is_exact_union_and_google_global_must_remain_covered(self):
        for key, value in (("AI", []), ("AI", self.services["AI"] + [rule("DOMAIN,extra.example")]),
                           ("GoogleFCM", [])):
            with self.subTest(key=key), self.assertRaises(ValueError):
                b.check_service_coverage({**self.services, key: value})

    def test_fcm_rejects_shared_suffix_accounts_and_sender_hosts(self):
        for token in ("DOMAIN-SUFFIX,googleapis.com", "DOMAIN,accounts.google.com",
                      "DOMAIN,fcm.googleapis.com"):
            with self.subTest(token=token), self.assertRaisesRegex(ValueError, "device endpoints"):
                b.check_service_coverage({**self.services, "GoogleFCM": self.services["GoogleFCM"] + [rule(token)]})

    def test_fcm_reuses_only_exact_device_hosts_from_mixed_source(self):
        config = b.load_toml(b.SOURCES / "upstreams.toml")["sets"]
        fetcher = Mock()
        hosts = ["android.apis.google.com", "device-provisioning.googleapis.com",
                 "firebaseinstallations.googleapis.com", "mtalk.google.com"]
        fetcher.text.return_value = "\n".join(["IP-CIDR,192.0.2.0/24,no-resolve",
                                               *(f"DOMAIN,{host}" for host in hosts)])
        ip, _ = b.build_upstream_set("IP/GoogleFCM", config["IP/GoogleFCM"], "", fetcher)
        sets = {"GoogleFCM": b.RuleSet(self.services["GoogleFCM"], "domain"), "IP/GoogleFCM": ip}
        b.include_exact_domains(sets, config, fetcher)
        self.assertEqual(ip.rules, [rule("IP-CIDR,192.0.2.0/24")])
        self.assertCountEqual(sets["GoogleFCM"].rules, [b.Rule("DOMAIN", host) for host in hosts])
        fetcher.text.return_value += "\nDOMAIN-SUFFIX,google.com"
        with self.assertRaisesRegex(ValueError, "exact hostnames"):
            b.include_exact_domains(sets, config, fetcher)

    def test_reviewed_download_and_speed_hosts_preserve_provider_behavior(self):
        config = b.load_toml(b.SOURCES / "upstreams.toml")["sets"]
        for name, hosts in (("SteamCN", ["trts.baishancdnx.cn", "st-bak.viv.wanwang.space"]),
                            ("Speedtest", ["speedtest.googlefiber.net", "speedtest.googlefiber.com"]),
                            ("GameDownload", ["steampipe.steamcontent.tnkjmec.com"])):
            self.assertTrue(config[name]["merge_manual"])
            manual = b.parse_classical_yaml(b.SOURCES / f"manual/{name}.yaml")
            self.assertCountEqual(manual, [b.Rule("DOMAIN", host) for host in hosts])
            upstream = b.RuleSet([rule("DOMAIN-SUFFIX,existing.example")], config[name]["behavior"])
            merged = b.merge_rule_sets(name, b.RuleSet(manual, "classical"), upstream)
            self.assertEqual(merged.behavior, "domain")
            self.assertEqual(merged.rules, manual + upstream.rules)

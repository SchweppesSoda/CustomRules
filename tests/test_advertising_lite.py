"""Offline checks for both Egern modules. No feed, private profile or PyYAML required."""
from collections import Counter
from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import generate_advertising_lite as gen


FMZ, WALVEZ = gen.SOURCES
FULL, LITE = gen.TIERS
HOST = "a.example.org"
RAW = rb"""
[Rule]
DOMAIN,b.example.org,REJECT
URL-REGEX,"^https://b\.example\.org/ad$",REJECT-DROP
[URL Rewrite]
^https?://(a|b|c|d)\.example\.org/splash - reject-200
^https://a\.example\.org/slot https://bad.example/ 302
^https://a\.example\.org/ - reject
^https://a\.example\.org/.* - reject
^https://a\.example\.org/login - reject
^https://a\.example\.org/pay/ok - reject
^https://a\.example\.org/(advert|security/update|adviser) - reject
[Body Rewrite]
^https://a\.example\.org/unwanted - reject
[Map Local]
^https://a\.example\.org/json data-type=text data="{}" status-code=200 header="Content-Type:application/json"
^https://a\.example\.org/remote data-type=file data="https://bad.example/"
^https://a\.example\.org/custom data-type=text data="<script>" status-code=200
[Script]
evil = type=http-request,pattern=.*,script-path=https://bad.example/evil.js
[MITM]
hostname = %APPEND% a.example.org, b.example.org, c.example.org, -c.example.org, *.example.org
"""
POLICY = {HOST: {"splash": "open", "json": "extra", "advert": "ad"},
          "b.example.org": {"ad$": "ad", "splash": "dual"},
          "c.example.org": {"splash": "open"}, "d.example.org": {"splash": "open"}}


class ParserTests(unittest.TestCase):
    def test_exact_ceiling_independent_of_feeds(self):
        policy = gen.load_policy()
        self.assertEqual(len(policy), 718)
        names = ("\n".join(sorted(policy)) + "\n").encode("ascii")
        self.assertEqual(hashlib.sha256(names).hexdigest(),
                         "9c12419238e81e303e81938fa2985ee09752401277eed5d825e6b45b0a362632")
        self.assertFalse(policy["m.ctrip.com"])
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "hosts"
            original = gen.HOSTS.read_text(encoding="ascii")
            for suffix in ("*.example.org", "host.example.org:443", "another.example.org",
                           "a.example.org\na.example.org", "evil.org/", "   "):
                path.write_text(original + suffix + "\n", encoding="ascii")
                with self.assertRaises(ValueError):
                    gen.load_policy(path)
            for entry in ("bad:ad", "ad:", "ad:.*", "ad:foo ad:foo", "open::65536/foo"):
                path.write_text(original.replace("m.ctrip.com\n", f"m.ctrip.com {entry}\n"), encoding="ascii")
                with self.assertRaises(ValueError):
                    gen.load_policy(path)

    def test_only_reviewed_branches_from_declared_hosts_and_fixed_replies(self):
        feed = gen.parse(FMZ, RAW, set(POLICY))
        self.assertEqual(feed.hosts, {HOST, "b.example.org"})
        self.assertEqual(feed.counts["ignored_action"], 3)
        with patch.object(gen, "LOCAL_ROUTES", ()):
            rules = gen.choose({FMZ: feed, WALVEZ: gen.Feed(set(), [], Counter())}, POLICY, Counter())
        self.assertCountEqual([(e.host, e.path, e.reply, kind) for e, kind in rules], [
            ("b.example.org", "ad$", "reject", "ad"), (HOST, "splash", "reject-200", "open"),
            ("b.example.org", "splash", "reject-200", "extra"),
            (HOST, "advert", "reject", "ad"), (HOST, "json", "reject-dict", "extra")])
        with self.assertRaisesRegex(ValueError, "Local scope"):
            gen.choose({FMZ: feed, WALVEZ: gen.parse(WALVEZ, RAW, set(POLICY))}, POLICY, Counter())

    def test_malformed_or_partial_inputs_fail_closed(self):
        for bad in (b"", b"<html>error</html>", b"\0" + RAW, b"\xff" + RAW,
                    RAW.split(b"[MITM]")[0], RAW + RAW, b"x" * (gen.LIMIT + 1),
                    RAW.replace(b"[Map Local]", b"[Map]"), RAW.replace(b"REJECT-DROP", b"BROKEN"),
                    RAW.replace(b"/login", b"/[broken"), RAW.replace(b" - reject-200", b" - rejec"),
                    RAW.replace(b"%APPEND%", b"%REPLACE%"), RAW.replace(b"-c.", b"-*."),
                    RAW.rstrip(), RAW + b"\nhostname = %APPEND% other.org\n",
                    RAW.rstrip() + b", \n", RAW + b"\n[Script]\n"):
            with self.assertRaises(ValueError, msg=bad[:50]):
                gen.parse(FMZ, bad, set(POLICY))
        kfc = gen.KNOWN_BAD[1].encode("ascii")
        sample = RAW.replace(b"[URL Rewrite]", b"[URL Rewrite]\n" + kfc + b" - reject")
        self.assertEqual(gen.parse(FMZ, sample, set(POLICY)).counts["known_invalid"], 1)
        with self.assertRaises(ValueError):
            gen.parse(WALVEZ, sample, set(POLICY))

    def test_authority_and_safe_path_projection(self):
        def project(raw):
            return [gen.Entry(*p, "reject", FMZ, 1) for p in gen.project(raw, {HOST})]

        for unsafe in (r"^https://.*/any", r"^https://a\.example\.org.*",
                       r"^https://a\.example\.org:443", r"^https://a\.example\.org:65536/ad",
                       r"^https://a\.example\.org:\d+/ad", r"^https://a\.example\.org/.+",
                       r"^https://a\.example\.org/foo|.*", r"^https://a\.example\.org/(?!bar)",
                       r"^https://a\.example\.org/(a)\1", r"^https://a\.example\.org/\.*ad",
                       r"^https://a\.example\.org/(ad)+", r"^https://a\.example\.org/x/../ad",
                       r"^https://a\.example\.org/(a|b)(a|b)(a|b)(a|b)(a|b)"):
            self.assertFalse(project(unsafe), unsafe)
        routes = project(r"^https?:\/\/a.example.org(\/v\d)?\/(ad|launch\.json)")
        self.assertEqual(len(routes), 4)
        for url in ("https://a.example.org/ad", "http://a.example.org/v2/launch.json?x=1"):
            self.assertEqual(sum(bool(re.search(e.pattern, url)) for e in routes), 1)
        for url in ("https://a.example.org.evil/ad", "https://a.example.org@other/ad",
                    "https://axexamplexorg/ad", "https://a.example.org/v1/launchXjson",
                    "https://a.example.org/adviser", "https://a.example.org/ad/setting"):
            self.assertFalse(any(re.search(e.pattern, url) for e in routes), url)
        self.assertEqual(project("https://a.example.org:443/ad")[0].family, ":443/ad")
        self.assertFalse(project("https://dili.sqcosmos.com/jiekou/endpage/ad"))
        self.assertFalse(project("http://dili.sqcosmos.com/jiekou/endpage/other"))
        self.assertEqual(len(project("http://dili.sqcosmos.com/jiekou/endpage/ad")), 1)
        self.assertFalse(list(gen.project("https://.*/advert", {"dapis.mting.info"})))

    def test_narrowing_keeps_only_supported_prefixes_and_query_semantics(self):
        examples = (
            (r"^https?://jad-api\.jin10\.com/ad", "jad-api.jin10.com", ["ad", r"ad\d/"]),
            (r"^https?://ocean\.shuqireader\.com/api/route/iosReadPage/ad.+", "ocean.shuqireader.com",
             ["api/route/iosReadPage/adV2"]),
            (r"^https://pan\.baidu\.com/buy/ad/conf\?.*type=splashMode", "pan.baidu.com",
             [r"buy/ad/conf\?type=splashMode"]),
            (r"^https?://www\.example\.org/v1/ads/*", "www.example.org", ["v1/ads"]),
        )
        for raw, host, paths in examples:
            self.assertFalse(list(gen.project(raw, set())))
            self.assertEqual([p for *_, p in gen.project(raw, {host})], paths)
        self.assertEqual(gen.render_path(r"ads$"), "ads$")
        self.assertNotRegex("ads?x=1", "^" + gen.render_path(r"ads$"))
        self.assertNotRegex("ads", "^" + gen.render_path(r"ads\?"))
        self.assertNotRegex("ad/list?placement=first2", "^" + gen.render_path(r"ad/list\?placement=first"))

    def test_full_only_selectors_stay_within_their_upstream_conditions(self):
        cases = (
            ("sfo.mddcloud.com.cn", r"api/v\d/sfo/popup_displays?",
             ("api/v2/sfo/popup_display", "api/v2/sfo/popup_displays"), ("api/v2/sfo/popup_displaySettings",)),
            ("api.hengdianfilm.com", r"/cinema/queryAvailableBannerInfo/2\?cid=",
             ("/cinema/queryAvailableBannerInfo/2?cid=123",),
             ("cinema/queryAvailableBannerInfo/2?cid=123", "/cinema/queryAvailableBannerInfo/2?cid=",
              "/cinema/queryAvailableBannerInfo/2?cid=1&cid=2", "/cinema/queryAvailableBannerInfo/1?cid=1")),
            ("home.mi.com", r"cgi-op/api/v\d/recommendation", ("cgi-op/api/v4/recommendation/banner",),
             ("cgi-op/api/v4/recommendation", "cgi-op/api/v4/recommendation/myTab")),
            ("oneapp-api.faw-vw.com", "content/.*Code=VWAPP_ICE_OPEN_SCREEN_ADS",
             ("content/booth/getBoothList/v1?showPositionCode=VWAPP_ICE_OPEN_SCREEN_ADS",),
             ("content/Code=VWAPP_ICE_OPEN_SCREEN_ADS", "content/other?showPositionCode=VWAPP_ICE_OPEN_SCREEN_ADS")),
            ("ad.ysepay.com", r"yst-ad/ST101001/[0-9]{11}\.jpg", ("yst-ad/ST101001/12345678901.jpg",),
             ("yst-ad/ST101001/1234567890.jpg", "yst-ad/ST101001/123456789012.jpg", "yst-ad/ST101001/a1234567890.jpg")),
            ("ocean.shuqireader.com", "api/ad/adserver/.+", ("api/ad/adserver/42",),
             ("api/ad/adserver/.", "api/ad/adserver/consent", "api/ad/adserver/42/user")),
        )
        policy = gen.load_policy()
        for host, raw, allowed, denied in cases:
            source = "^https?://" + re.escape(host) + "/" + raw
            self.assertFalse(list(gen.project(source, set())))
            routes = [gen.Entry(*parts, "reject", FMZ, 1) for parts in gen.project(source, {host})]
            gen.check_examples(routes)
            for path in allowed + denied:
                url = f"https://{host}/{path}"
                matches = [e for e in routes if re.search(e.pattern, url)]
                self.assertEqual(len(matches), int(path in allowed), url)
                if matches:
                    self.assertRegex(url, source)
                    self.assertNotIn(policy[host][matches[0].family], gen.LITE)
        for path in (r"/cinema/queryAvailableBannerInfo/2\?cid=", r"poster/[0-9]{4}.jpg",
                     r"poster/[a-z]{32}.jpg", r"poster/[0-9]{1,100}.jpg", r"poster/[0-9]{11}+.jpg"):
            self.assertFalse(list(gen.project(f"https://{HOST}/{path}", {HOST})), path)
        stats = r"x.seeyouyima.com/adx/staticstics\?"
        for prefix in ("https://", "https?://", "http://other."):
            self.assertFalse(list(gen.project(prefix + stats, {"x.seeyouyima.com"})))
        self.assertFalse(list(gen.project("http://" + stats[:-2], set())))
        self.assertEqual(len(list(gen.project("http://" + stats, set()))), 1)

    def test_plain_http_intersection_never_enables_inspection(self):
        host = "go.babytree.com"
        path = "go_pregnancy/api/index_activity/get_app_index_activity"
        source = "https?://" + host + "/" + path
        self.assertEqual(list(gen.project(source, {host})), [(host, "http", "", path + r"\?")])
        for bad in (source.replace("https?", "https"), source.replace("https?", "http"),
                    source.replace(".com/", ".com:8443/"), source + "More",
                    source.replace("get_app_index_activity", "sign_h_5")):
            self.assertFalse(list(gen.project(bad, {host})))
        entry = gen.Entry(host, "http", "", path + r"\?", "space", FMZ, 1)
        self.assertEqual(gen.route_kind(entry, {}), "promo")
        for bad in (gen.replace(entry, scheme="https?"), gen.replace(entry, port=":443"),
                    gen.replace(entry, path=path)):
            with self.assertRaisesRegex(ValueError, "cleartext"):
                gen.route_kind(bad, {})

    def test_success_envelope_requires_the_exact_homepage_bubble(self):
        statement = gen.BUBBLE + " data-type=" + gen.BUBBLE_RESPONSE
        self.assertEqual(gen.extract("map local", statement), (gen.BUBBLE, "code-zero"))
        self.assertEqual(gen.REPLIES["code-zero"], {
            "status": 200, "headers": {"Content-Type": "application/json"}, "body": '{"code":0}'})
        self.assertIsNone(gen.extract("map local", statement.replace("homepage", "checkout")))
        for bad in (statement.replace("0}", "1}"), statement.replace("0}", '0,"data":"external"}'),
                    statement + " status-code=201", gen.BUBBLE + ' data-type=file data="https://other.example/"'):
            with self.assertRaisesRegex(ValueError, "bubble payload"):
                gen.extract("map local", bad)
        policy = gen.load_policy()
        promo = gen.Entry("mall.meituan.com", "https?", "", "api/c/homepage/bubble/operate/info", "code-zero", FMZ, 1)
        other = gen.replace(promo, path="api/c/homepage/splash")
        with patch.multiple(gen, LOCAL_ROUTES=(), OUTPUT_LIMITS={FULL: {}, LITE: {}},
                            REQUIRED=()), redirect_stdout(io.StringIO()):
            gen.validate(FULL, [promo], policy)
            image = gen.replace(promo, host="home.mi.com", path="cgi-op/api/v1/recommendation/banner",
                                reply="reject-img")
            for bad in (image, other, gen.replace(promo, reply="reject"), gen.replace(promo, source=WALVEZ)):
                with self.assertRaisesRegex(ValueError, "unapproved"):
                    gen.validate(FULL, [bad], policy)
            with self.assertRaisesRegex(ValueError, "unapproved"):
                gen.validate(LITE, [promo], policy)

    def test_conflicting_protocols_source_priority_and_dual_evidence(self):
        one = gen.Entry(HOST, "https", "", "v2/ad", "reject", FMZ, 1)
        two = gen.Entry(HOST, "https?", "", "v2/ad", "reject-dict", WALVEZ, 1)
        policy = {HOST: {"v#/ad": "dual"}}
        stats = Counter()
        feeds = {FMZ: gen.Feed({HOST}, [one, one], Counter()), WALVEZ: gen.Feed({HOST}, [two], Counter())}
        with patch.object(gen, "LOCAL_ROUTES", ()):
            result = gen.choose(feeds, policy, stats)
            self.assertEqual([(e.scheme, e.reply, k) for e, k in result],
                             [("https", "reject", "dual"), ("http", "reject-dict", "dual")])
            self.assertEqual(stats["reply conflict"], 1)
            feeds[WALVEZ].entries.clear()
            self.assertEqual(gen.choose(feeds, policy, Counter()), [(one, "extra")])
            feeds[FMZ].hosts.clear()
            with self.assertRaisesRegex(ValueError, "Undeclared route"):
                gen.choose(feeds, policy, Counter())
        with self.assertRaisesRegex(ValueError, "Overlapping"):
            gen.check_examples([one, two])


class InstalledTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = {}
        for name in (FULL, LITE):
            text = (gen.OUTPUT / (name + ".yaml")).read_text(encoding="utf-8")
            header, body = text.split("\nrewrites:\n")
            records, scope = body.split("\nmitm:\n  hostnames:\n    includes:\n")
            hosts = [s.removeprefix("      - ") for s in scope.splitlines()]
            lines = records.splitlines()
            rules = [(re.compile(json.loads(a.removeprefix("  - match: "))),
                      json.loads(b.removeprefix("    actions: ")))
                     for a, b in zip(lines[::2], lines[1::2], strict=True)]
            cls.files[name] = header, records, rules, hosts

    def test_exact_host_usage_and_no_script_or_remote_response(self):
        policy = gen.load_policy()
        for name, (header, records, rules, hosts) in self.files.items():
            metadata = [s for s in header.splitlines() if not s.startswith("#")]
            self.assertEqual(len(metadata), 2)
            self.assertEqual(metadata[0], f"name: {name}")
            self.assertTrue(metadata[1].startswith("description: "))
            for url in gen.SOURCES.values():
                self.assertRegex(header, re.escape(url) + r" sha256=[a-f0-9]{64}\n")
            self.assertEqual(len(rules), len({m.pattern for m, _ in rules}))
            self.assertEqual(records.splitlines(), [
                line for m, a in rules for line in ("  - match: " + json.dumps(m.pattern),
                                                     "    actions: " + json.dumps(a))])
            lo, hi = gen.OUTPUT_LIMITS[name]["rules"]
            self.assertTrue(lo <= len(rules) <= hi)
            lo, hi = gen.OUTPUT_LIMITS[name]["hosts"]
            self.assertTrue(lo <= len(hosts) <= hi)
            kinds = gen.KINDS if name == FULL else gen.LITE
            approved = {h for h, routes in policy.items() if set(routes.values()) & kinds}
            approved.update(h for h, _, k in gen.LOCAL_ROUTES if k in kinds)
            self.assertTrue(set(hosts) <= approved <= policy.keys())
            self.assertFalse(set(hosts) & gen.HTTP_ONLY.keys())
            self.assertFalse(any(re.search(r"bank|cmbchina|spdb|icbc|\.ctrip\.com$", h) for h in hosts))
            used = set()
            for match, actions in rules:
                self.assertNotRegex(match.pattern, r"\.\*|\.\+|\(\?[=!<]|\\[1-9]")
                scheme, authority = match.pattern.split("/", 3)[0:3:2]
                self.assertIn(scheme, ("^http:", "^https:", "^https?:"))
                domain, _, port = authority.partition(":")
                host = domain.replace(r"\.", ".")
                self.assertEqual(host.replace(".", r"\."), domain)
                if port:
                    self.assertTrue(gen.valid_port(":" + port))
                if scheme != "^http:":
                    used.add(host)
                else:
                    self.assertIn(host, policy.keys() | gen.HTTP_ONLY.keys())
                self.assertIn(actions, [[{"respond": v}] for v in gen.REPLIES.values()])
                if name == LITE:
                    self.assertNotIn("base64", json.dumps(actions))
            self.assertEqual(hosts, sorted(used))

    def test_shared_input_hashes_and_ordered_subsets_including_responses(self):
        full, lite = self.files[FULL], self.files[LITE]
        self.assertEqual(full[0].splitlines()[:4], lite[0].splitlines()[:4])
        self.assertTrue(full[1].startswith(lite[1] + "\n"))
        self.assertLess(len(lite[2]), len(full[2]))
        self.assertLess(set(lite[3]), set(full[3]))

    def test_business_controls_and_unambiguous_positive_requests(self):
        both = gen.REQUIRED + (
            "https://api.kkmh.com/v5/ad/show", "https://maicai.api.ddxq.mobi/advert/startUpScreen",
            "https://axxd.xmseeyouyima.com/v1/getad?slot=1", "https://appconf.mail.163.com/mmad/get.do",
            "https://www.xiaohongshu.com/api/sns/v1/ads/resource",
            "https://pan.baidu.com/rest/2.0/pcs/adv?pos=1",
            "https://webboot.zhangyue.com/zyapi/bookstore/ad/",
            "https://webboot.zhangyue.com/bookstore/ad/",
            "https://pan.baidu.com/rest/2.0/pcs/adx",
            "https://ih2.ireader.com/bookstore/ad/22",
            "https://ccsp-egmas.sf-express.com/cx-app-base/base/app/ad/queryAdImages",
            "https://ccsp-egmas.sf-express.com/cx-app-base/base/app/ad/queryInfoFlow",
            "http://dili.sqcosmos.com/jiekou/endpage/ad",
            "https://bp-api.bestv.com.cn/cms/api/free/open/advertisingV2",
            "http://bp-api.bestv.com.cn/cms/api/free/open/advertisingV2",
        )
        full_only = (
            "https://ccsp-egmas.sf-express.com/cx-app-base/base/app/ad/",
            "https://dj.palmestore.com/zyapi/bookstore/ad/",
            "https://api-cfg.wtzw.com/v1/splash/1",
            "https://j1.pupuapi.com/client/marketing/banner/v7?position_types=100&store_id=123",
            "https://api.m.jd.com/client.action?functionId=queryMaterialAdverts&v=1",
            "https://m.client.10010.com/mobileService/customer/get_startadv",
            "https://api.douban.com/b1/common_ads?x=1",
            "https://cdke.youdao.com/course3/recommend/dict/startup",
            "https://api2.yaduo.com/atourlife/activity/appLaunch",
            "https://ocean.shuqireader.com/api/route/iosReadPage/adV2?book=1",
            "https://jad-api.jin10.com/ad2/",
            "https://zone.guiderank-app.com/guiderank-web/app/popUpAdCollection/getActiveCollection.do",
            "https://api.yikaobang.com.cn/index.php/client/main/ads?channel=2",
            "https://acs.m.taobao.com/gw/mtop.film.mtopindependentadvertiseapi.queryadvertise/1.0/",
            "https://acs.m.taobao.com/gw/mtop.film.mtopitemadvertiseapi.queryadvertise/2.0/?type=test",
        )
        negative = gen.PROTECTED + (
            "https://api.douban.com.invalid/v2/app_ads/splash", "https://api.douban.com/v2/app_ads/account",
            "https://api.yikaobang.com.cn/index.php/version/version/check",
            "https://cdke.youdao.com/course3/user/progress",
            "https://api2.yaduo.com/atourlife/order/appLaunch",
            "https://ocean.shuqireader.com/api/route/iosReadPage/address",
            "https://ocean.shuqireader.com/api/route/iosReadPage/adV20",
            "https://ocean.shuqireader.com/api/route/ios/readPage",
            "https://jad-api.jin10.com/adviser", "https://jad-api.jin10.com/ad2/account",
            "https://api.xiaoheihe.cn/account/get_user_info",
            "https://bp-api.bestv.com.cn/cms/api/free/open/advertisingV20",
            "https://acs.m.taobao.com/gw/mtop.film.mtopitemadvertiseapi.queryadvertise/pay",
            "https://acs.m.taobao.com/gw/mtop.film.mtopitemadvertiseapi.queryadvertisement/1.0/",
            "https://acs.m.taobao.com/gw/mtop.film.mtopitemadvertiseapi.queryorder/1.0/",
            "https://api.kkmh.com/v5/ad/profile", "https://api.kkmh.com/v5/ad/showing",
            "https://api.gotokeep.com/anno/v2/upgrade/check", "https://api.gotokeep.com/training/box/config",
            "https://api.xiaoyuzhoufm.com/v1/flashcard", "https://api.xiaoyuzhoufm.com/v1/category",
            "https://pan.baidu.com/rest/2.0/pcs/advice", "https://pan.baidu.com/buy/ad/conf?type=splashMode2",
            "https://api.m.jd.com/client.action?functionId=queryMaterialAdvertsForUser",
            "https://m.client.10010.com/mobileService/customer/accountListData",
            "https://m.ctrip.com/restapi/soa2/13916/json/tripAds",
            "https://webboot.zhangyue.com/zyapi/bookstore/user/mytab",
            "https://ccsp-egmas.sf-express.com/cx-app-base/base/app/ad/queryInfoFlowMore",
            "https://ccsp-egmas.sf-express.com/cx-app-base/base/app/appHomeConfig/query",
            "https://www.xiaohongshu.com/api/sns/v1/system_service/splash_config",
            "https://j1.pupuapi.com/client/marketing/advertisement/v1?position=1",
            "https://mbank5.jsbchina.cn:443/account", "https://openapi.boc.cn/unlogin/app/cbsp/query_ad_list",
            "https://peisongapi.meituan.com/api/v1/appstatus?ad",
            "https://images.pinduoduo.com/item", "https://dili.sqcosmos.com/jiekou/endpage/ad",
        ) + tuple("https://j1.pupuapi.com/client/marketing/banner/v7?" + q for q in (
            "position_types=2", "position_types=1000", "position_types=100&position_types=2",
            "position_types=100&store_id=", "position_types=100&foo=1", "position_types=100,2"))
        for name, (_, _, rules, _) in self.files.items():
            for url in both + full_only + negative:
                matches = [actions for m, actions in rules if m.search(url)]
                self.assertEqual(len(matches), int(url in both or (name == FULL and url in full_only)), url)
                if url.endswith("advertisingV2"):
                    reply = "reject-dict" if url.startswith("https:") else "reject-200"
                    self.assertEqual(matches, [[{"respond": gen.REPLIES[reply]}]])
                if url.endswith(("queryAdImages", "queryInfoFlow")):
                    reply = "reject-200" if url.endswith("queryAdImages") else "reject-dict"
                    self.assertEqual(matches, [[{"respond": gen.REPLIES[reply]}]])

    def test_full_promotion_boundaries_and_sensitive_neighbours(self):
        vw = "https://oneapp-api.faw-vw.com/content/booth/getBoothList/v1?showPositionCode="
        app = "https://api.sodalife.xyz/v1/posters?location=SODA_APP%3A"
        passenger = "https://gw-passenger.01zhuanche.com/gw-passenger/zhuanche-passenger-token/leachtoken/webservice/"
        assets = "https://ossweb-img.qq.com/upload/adw/image/123/20261031/"
        samples = {
            "http://x.seeyouyima.com/adx/staticstics?probe=1": "reject",
            "http://go.babytree.com/go_tool/api/feeding_record/get_home_banner_info": "reject-dict",
            "http://go.babytree.com/go_pregnancy/api/index_activity/get_app_index_activity?app=1": "space",
            "https://hweb-manager.huazhu.com/notice/getAppPopupNotifyAlert": "reject-dict",
            "https://api.kmovie.gifshow.com/rest/n/kmovie/app/banner": "reject-200",
            "https://api.hengdianfilm.com//cinema/queryAvailableBannerInfo/4?cid=100": "reject-dict",
            "https://api.gotokeep.com/kprime/v2/popups/primeGuide": "reject",
            "https://home.mi.com/cgi-op/api/v2/recommendation/banner": "reject-200",
            "https://home.mi.com/cgi-op/api/v1/recommendation/carousel/banners": "reject-dict",
            "https://magev6.if.qidian.com/argus/api/v1/bookshelf/getTopOperation": "reject-dict",
            "https://mall.meituan.com/api/c/homepage/bubble/operate/info": "code-zero",
            "https://app.flymodem.com.cn/Appapi/Public/welecome": "reject",
            "http://app.flymodem.com.cn/Appapi/Public/welecome": "reject-200",
            "https://s3plus.meituan.net/v1/mss_1/brandcpt-vedio/2.zip": "reject-dict",
            "https://ad.ysepay.com/yst-ad/ST101001/12345678901.jpg": "reject",
            assets + "abc9" * 8 + ".jpeg": "space",
            passenger + "homepage/queryADs": "reject",
            vw + "VWAPP_ICE_OPEN_SCREEN_ADS": "reject-200",
            app + "HOME%3ABOTTOM": "reject-dict",
        }
        denied = gen.PROTECTED + (
            vw + "VWAPP_MEB_OPEN_SCREEN_ADS", vw + "VWAPP_ICE_HOME_OWNER_BANNER",
            vw + "VWAPP_ICE_OPEN_SCREEN_ADS&showPositionCode=OTHER",
            app + "MINE%3ABOTTOM", app + "HOME%3ABOTTOM&location=OTHER",
            assets + "abc9" * 7 + ".jpeg", assets + "abc9" * 8 + ".zip",
            passenger + "token/refresh", passenger + "homepage/queryADsByOrder",
            "https://ad.ysepay.com/payment/confirm", "https://ad.ysepay.com/yst-ad/ST101001/12345678901Xjpg",
            "https://service.haiersmarthomes.com/management/banner/getBannerList?source=4&source=5",
            "https://api.gotokeep.com/kprime/v2/popups/memberStatus",
            "http://go.babytree.com/go_tool/api/feeding_record/save",
            "http://go.babytree.com/go_pregnancy/api/sign/sign_h_5?app=1",
            "https://go.babytree.com/go_pregnancy/api/index_activity/get_app_index_activity?app=1",
            "https://hweb-manager.huazhu.com/bundle/upgrade/check",
            "https://home.mi.com/cgi-op/api/v1/recommendation", "https://home.mi.com/cgi-op/api/v1/device/list",
            "https://mall.meituan.com/api/c/homepage/bubble/operate/claim",
            "https://res.kfc.com.cn/CRM/kfcad/apphome6/menu.json?store=1",
            "https://appdmkj.5idream.net/v2/login/message/tip",
            "https://open3.vistastory.com/v3/api/account/get_popup",
            "https://api.ulife.group/signintask/adServing", "https://apiwz.midukanshu.com/advert/treasureInfo",
            "https://dsa-mfp.fengshows.cn/mfp/mfpMultipleDelivery.do?action=login&adunitid=1",
            "https://r.inews.qq.com/adsBlacklist", "https://r.inews.qq.com/getQQNewsRemoteConfig",
        )
        for name, (_, _, rules, hosts) in self.files.items():
            self.assertFalse(set(hosts) & {
                "sso.ifanr.com", "client-api-v2.oray.com", "client-api.oray.com", "order-app-api.lbdj.com",
                "osg-service.sgcc.com.cn", "promote-trx.helipay.com", "api.xueqiu.com", "patientgate.91160.com",
            })
            for url in (*samples, *denied):
                expected = []
                if name == FULL and url in samples:
                    expected = [[{"respond": gen.REPLIES[samples[url]]}]]
                self.assertEqual([a for m, a in rules if m.search(url)], expected, url)


class RefreshTests(unittest.TestCase):
    def test_independent_lower_and_upper_bounds(self):
        for name, limits in (gen.FEED_LIMITS | gen.OUTPUT_LIMITS).items():
            valid = Counter({k: (lo + hi) // 2 for k, (lo, hi) in limits.items()})
            gen.bounds(name, valid, limits)
            for key, (lo, hi) in limits.items():
                for bad in (lo - 1, hi + 1):
                    with self.assertRaises(ValueError, msg=(name, key)):
                        gen.bounds(name, Counter({**valid, key: bad}), limits)
        with self.assertRaises(ValueError):
            gen.build({FMZ: RAW})
        with redirect_stdout(io.StringIO()), self.assertRaisesRegex(ValueError, "expected"):
            gen.build({FMZ: RAW, WALVEZ: RAW})

    def test_rejected_downloads_cannot_become_snapshots(self):
        with patch.object(gen, "build_opener") as opener:
            response = opener.return_value.open.return_value.__enter__.return_value
            response.status = 200
            response.geturl.return_value = gen.SOURCES[FMZ]
            response.read.return_value = RAW
            response.getheader.return_value = str(len(RAW) + 1)
            with self.assertRaisesRegex(ValueError, "Incomplete"):
                gen.read_inputs(Path("."), False)
            response.geturl.return_value = "https://other.example.org/redirect"
            with self.assertRaisesRegex(ValueError, "Unexpected"):
                gen.read_inputs(Path("."), False)
            with self.assertRaisesRegex(ValueError, "redirected"):
                gen.NoRedirect().redirect_request(None, None, 302, "", {}, "https://other.example.org")

    def test_end_to_end_offline_pair_check_and_failed_candidate(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(gen, "build_opener") as network, \
                patch.multiple(gen, load_policy=lambda: POLICY, LOCAL_ROUTES=(),
                               FEED_LIMITS={FMZ: {}, WALVEZ: {}}, OUTPUT_LIMITS={FULL: {}, LITE: {}},
                               REQUIRED=("https://a.example.org/splash",)), redirect_stdout(io.StringIO()):
            folder = Path(folder)
            output = folder / "output"
            for name in gen.SOURCES:
                (folder / name).write_bytes(RAW)
            argv = ["generate", "--snapshot", str(folder), "--offline", "--output-dir", str(output)]
            with patch.object(sys, "argv", argv):
                gen.main()
                original = {p: p.read_bytes() for p in output.iterdir()}
                self.assertEqual({p.name for p in original}, {FULL + ".yaml", LITE + ".yaml"})
                gen.main()
                self.assertEqual(original, {p: p.read_bytes() for p in original})
                with patch.object(gen, "OUTPUT_LIMITS", {FULL: {}, LITE: {"rules": (20, 30)}}), \
                        patch.object(gen, "install") as write, self.assertRaisesRegex(ValueError, "expected"):
                    gen.main()
                write.assert_not_called()
                outside = gen.Entry("other.example.org", "https", "", "ad", "reject", FMZ, 1)
                with self.assertRaisesRegex(ValueError, "MITM expansion"):
                    gen.validate(FULL, [outside], POLICY)
                with self.assertRaisesRegex(ValueError, "unapproved"):
                    gen.validate(FULL, [gen.replace(outside, host=HOST, path="login")], POLICY)
                (folder / WALVEZ).write_bytes(b"truncated")
                with self.assertRaises(ValueError):
                    gen.main()
                self.assertEqual(original, {p: p.read_bytes() for p in original})
                (folder / WALVEZ).write_bytes(RAW)
            with patch.object(sys, "argv", argv + ["--check", "--review"]):
                gen.main()
                for path, saved in original.items():
                    path.write_bytes(b"drift")
                    with self.assertRaises(SystemExit):
                        gen.main()
                    self.assertEqual(path.read_bytes(), b"drift")
                    path.write_bytes(saved)
            network.assert_not_called()

    def test_write_failure_rolls_back_first_output_and_noop_preserves_mtime(self):
        first, second = (name + ".yaml" for name in gen.TIERS)
        old, new = {first: b"old", second: b"previous"}, {first: b"new", second: b"fresh"}
        replace = Path.replace

        def fail_second(path, target):
            if path.name == second:
                raise OSError("simulated second replace failure")
            return replace(path, target)

        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            gen.install(folder, old)
            times = {path: path.stat().st_mtime_ns for path in folder.iterdir()}
            with patch.object(Path, "replace", side_effect=AssertionError("unexpected write")):
                gen.install(folder, old)
            self.assertEqual(times, {path: path.stat().st_mtime_ns for path in folder.iterdir()})
            for existing in (True, False):
                if not existing:
                    (folder / first).unlink()
                before = {p: p.read_bytes() for p in folder.iterdir()}
                with patch.object(Path, "replace", fail_second), self.assertRaises(OSError):
                    gen.install(folder, new)
                self.assertEqual(before, {p: p.read_bytes() for p in folder.iterdir()})

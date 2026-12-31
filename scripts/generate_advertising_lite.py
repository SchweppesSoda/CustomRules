"""Build the two script-free Egern advertising modules from the same reviewed feeds."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass, replace
import hashlib
import json
from pathlib import Path
import re
import tempfile
from typing import Iterator
from urllib.request import HTTPRedirectHandler, build_opener

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "Egern/Modules"
HOSTS = OUTPUT / "Advertising.hosts"
TIERS = ("AdvertisingFull", "AdvertisingLite")
SOURCES = {
    "blockAds.module": "https://raw.githubusercontent.com/fmz200/wool_scripts/main/Surge/module/blockAds.module",
    "StartUpAds_Selected.sgmodule": "https://raw.githubusercontent.com/Walvez/surge-startup-ads/main/dist/StartUpAds_Selected.sgmodule",
}
LIMIT = 2_000_000
# Only fixed, inert local replies. Never pass through upstream actions, headers or payloads.
REPLIES = {
    "reject": {"status": 404},
    "reject-200": {"status": 200},
    "space": {"status": 200, "body": " "},
    "reject-dict": {"status": 200, "headers": {"Content-Type": "application/json"}, "body": "{}"},
    "code-zero": {"status": 200, "headers": {"Content-Type": "application/json"}, "body": '{"code":0}'},
    "reject-img": {"status": 200, "headers": {"Content-Type": "image/gif"},
                   "body": {"base64": "R0lGODlhAQABAIAAAP///wAAACH5BAEAAAAALAAAAAABAAEAAAICRAEAOw=="}},
}
LOCAL = {
    'text data="{}" status-code=200 header="Content-Type:application/json"': "reject-dict",
    'text data=" " status-code=200': "space",
    'text data="" status-code=404': "reject",
    'tiny-gif status-code=200': "reject-img",
}
HOST_NAME = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")

# The previous generator used 718 exact names. This pin covers the names, including
# those with no active permissions. Moving an upstream wildcard cannot add a host.
CEILING_SHA256 = "9c12419238e81e303e81938fa2985ee09752401277eed5d825e6b45b0a362632"
LITE = {"open", "ad", "dual"}
KINDS = LITE | {"extra", "media", "sdk", "promo"}


@dataclass(frozen=True)
class Cleartext:
    source_scheme: str
    kind: str
    paths: tuple[str, ...]


# Pin the upstream scheme too. Even a dual-protocol BabyTree source can
# supply only HTTP here. The other two hosts are outside the MITM ceiling.
HTTP_ONLY = {
    "dili.sqcosmos.com": Cleartext("http", "ad", ("jiekou/endpage/ad",)),
    "x.seeyouyima.com": Cleartext("http", "sdk", (r"adx/staticstics\?",)),
    "go.babytree.com": Cleartext("https?", "promo", (
        "go_tool/api/feeding_record/get_home_banner_info",
        r"go_pregnancy/api/index_activity/get_app_index_activity\?",
    )),
}
# Only this exact upstream statement can map to a success envelope. No parsing,
# copying or evaluation of arbitrary inline data, even on the same host.
BUBBLE = r"^https?:\/\/mall\.meituan\.com\/api\/c\/homepage\/bubble\/operate\/info"
BUBBLE_RESPONSE = 'text data="{"code": 0}" header="Content-Type:application/json"'
# fmz200 has a malformed KFC authority; do not repair it or relax validation
# for other expressions. The other feed independently supplies a valid rule.
KNOWN_BAD = ("blockAds.module", r"^https?:\/\/res\.kfc\.com.\cn\/advertisement\/")
PORT = re.compile(r":[1-9][0-9]{0,4}$")


@dataclass(frozen=True)
class Entry:
    host: str
    scheme: str
    port: str
    path: str
    reply: str
    source: str
    line: int
    allow_slash: bool = True

    @property
    def family(self) -> str:
        # Generalize API version components only, never product IDs, ports or query values.
        path = re.sub(r"(?i)(^|/)(v)(?:[0-9]+|\\d\+?)(?=/|$)", r"\1\2#", self.path)
        return (self.port + "/" if self.port else "") + path.replace(r"\?", "?")

    @property
    def pattern(self) -> str:
        host = self.host.replace(".", r"\.")
        return f"^{self.scheme}://{host}{self.port}/" + render_path(self.path, self.allow_slash)


def load_policy(path: Path = HOSTS) -> dict[str, dict[str, str]]:
    policy = {}
    for line in path.read_text(encoding="ascii").splitlines():
        if not line or line.startswith("#"):
            continue
        if not line.strip():
            raise ValueError("Whitespace-only policy line")
        host, *items = line.split()
        if not HOST_NAME.fullmatch(host) or host in policy:
            raise ValueError("Expected unique, exact DNS names")
        policy[host] = {}
        for item in items:
            kind, _, family = item.partition(":")
            port, sep, path = family.partition("/") if family.startswith(":") else ("", "", family)
            if port and (not sep or not valid_port(port)):
                raise ValueError(f"Bad port approval on {host}")
            sample = path.replace("v#", "v1").replace("V#", "V1").replace("?", r"\?")
            if kind not in KINDS or not safe_path(sample) or family in policy[host] or host in HTTP_ONLY:
                raise ValueError(f"Invalid or duplicate route approval on {host}")
            policy[host][family] = kind
    names = ("\n".join(policy) + "\n").encode("ascii")
    if hashlib.sha256(names).hexdigest() != CEILING_SHA256:
        raise ValueError("Reviewed inspection ceiling changed")
    return policy


def valid_port(port: str) -> bool:
    return bool(PORT.fullmatch(port)) and int(port[1:]) <= 65535


def extract(section: str, line: str) -> tuple[str, str] | None:
    if section == "url rewrite":
        m = re.fullmatch(r"(\S+)\s+-\s+(reject(?:-200|-dict|-img)?)", line)
        if m:
            return m[1], m[2]
    elif section == "map local":
        m = re.fullmatch(r"(\S+)\s+data-type=(.+)", line)
        if m and m[1] == BUBBLE:
            if m[2] != BUBBLE_RESPONSE:
                raise ValueError("Unexpected homepage bubble payload")
            return m[1], "code-zero"
        if m and m[2] in LOCAL:
            return m[1], LOCAL[m[2]]
    elif section == "rule":
        m = re.fullmatch(r'URL-REGEX,\s*"([^"]+)",\s*REJECT(?:-DROP)?', line)
        if m:
            return m[1], "reject"
    return None


def alternatives(value: str) -> list[str]:
    """Expand finite choices before review. No lookarounds, backrefs or unscoped |."""
    if re.search(r"\(\?(?!:)|\\[1-9()|]|\[[^\]]*[|()]", value):
        return []
    pending, result = [value], []
    budget = 128
    while pending:
        budget -= 1
        if budget < 0:
            return []
        part = pending.pop()
        group = re.search(r"\((?:\?:)?([^()]*)\)(\?)?", part)
        if not group:
            if not any(c in part for c in "()|"):
                result.append(part)
            continue
        before, after = part[:group.start()], part[group.end():]
        if after.startswith(("+", "*", "{", "?")):
            continue
        choices = group[1].split("|")
        if group[2]:
            choices.append("")
        if len(pending) + len(result) + len(choices) > 24:
            return []
        pending.extend(before + x + after for x in reversed(choices))
    return result


# Restrict a few non-literal host expressions to a known application. Never
# evaluate incoming regexes over host names, or use wildcards in the module.
SCOPED = {
    ".*flyert.*": ("www.flyert.com",),
    ".*mting.info": ("dapis.mting.info",),
    ".*.meituan.com": ("peisongapi.meituan.com", "wmapi.meituan.com"),
    ".+.pglstatp-toutiao.com": ("sf3-be-pack.pglstatp-toutiao.com",),
    ".+.pangolin-sdk-toutiao.com": ("api-access.pangolin-sdk-toutiao.com", "ether-pack.pangolin-sdk-toutiao.com"),
    "api.ys7.com.*": ("api.ys7.com",),
    "appgw.ddpai.com.*": ("appgw.ddpai.com",),
}

# Unqualified authorities are allowed only for these complete source tails.
SPECIAL = {
    ".*/yyting/advertclient/ClientAdvertList.action": "dapis.mting.info",
    ".+?/music/common/upload/t_splash_info/": "y.gtimg.cn",
}

# Both source expressions have a literal double slash. Keep that distinction
# without allowing arbitrary leading slashes or the separate remote-response slot.
CINEMA_SLOTS = {
    rf"/cinema/queryAvailableBannerInfo/{slot}\?cid=": rf"/cinema/queryAvailableBannerInfo/{slot}\?cid=\d+$"
    for slot in (2, 4)
}

# Explicit narrowings of broad or ambiguous upstream paths. The result still
# needs its own host, route and tier approval. No arbitrary regex substitution.
NARROW = {
    **{("api.hengdianfilm.com", path): (result,) for path, result in CINEMA_SLOTS.items()},
    # Preserve placement selectors, including the last value. An added key
    # or a repeated parameter can change the request's meaning.
    **{("api.sodalife.xyz", path): (path + "$",) for path in (
        r"v1/posters\?location=SODA_APP%3AHOME%3ABOTTOM", r"v1/posters\?location=SODA_APP%3AHOME%3ACENTER")},
    ("service.haiersmarthomes.com", r"management/banner/getBannerList\?source=4"): (
        r"management/banner/getBannerList\?source=4$",),
    ("dq.dxy.cn", r"api.php\?action=getpostbanners"): (r"api.php\?action=getpostbanners$",),
    ("ios.sspai.com", r"api/v3/recommend/page/get\?ad.*ios_home_modal"): (
        r"api/v3/recommend/page/get\?ad=ios_home_modal$",),
    ("promotion.medlive.cn", r"getcover-v2\?app_name"): (r"getcover-v2\?app_name=medlive$",),
    # The explicit ICE slot in Walvez and the booth selector in fmz200
    # describe the same launch placement. Never import the response script.
    ("oneapp-api.faw-vw.com", "content/.*Code=VWAPP_ICE_OPEN_SCREEN_ADS"): (
        r"content/booth/getBoothList/v1\?showPositionCode=VWAPP_ICE_OPEN_SCREEN_ADS$",),
    # Limit Walvez's recommendation prefix to the banner corroborated by
    # Kelee. Only the specific fmz200 rule supplies the carousel.
    ("home.mi.com", r"cgi-op/api/v\d/recommendation"): (r"cgi-op/api/v\d/recommendation/banner",),
    # Restrict these mixed-use applications to Kelee's exact request
    # boundaries. No sign-in endpoint, parameterized notice or upgrade.
    ("go.babytree.com", "go_pregnancy/api/index_activity/get_app_index_activity"): (
        r"go_pregnancy/api/index_activity/get_app_index_activity\?",),
    ("hweb-manager.huazhu.com", "notice/getAppPopupNotifyAlert"): ("notice/getAppPopupNotifyAlert$",),
    ("sfo.mddcloud.com.cn", r"api/v\d/sfo/popup_displays?"): (
        "api/v2/sfo/popup_display", "api/v2/sfo/popup_displays"),
    ("app.zhoudamozi.com", "ad/.+"): (r"ad/\d+",),
    ("ocean.shuqireader.com", "api/ad/adserver/.+"): (r"api/ad/adserver/\d+",),
    ("open3.vistastory.com", r"v\d/api.*get_popup"): (r"v\d/api/get_popup",),
    ("recite.perfectlingo.com", r"api/recite/floating-window/v\d/get-show.+"): (
        r"api/recite/floating-window/v\d/get-show\?",),
    ("res.kfc.com.cn", r"CRM/kfcad/apphome6/\w+.json\?"): (r"CRM/kfcad/apphome6/\d+.json\?",),
    ("static.xyzq.cn", "image/splash/opera3.*.jpg"): ("image/splash/opera3.jpg", r"image/splash/opera3\d+.jpg"),
    ("staticlive.douyucdn.cn", ".+/getStartSend"): (r"\w+/getStartSend",),
    ("wanciwangdata.oss-cn-beijing.aliyuncs.com", "startup/resource/content.+"): (
        "startup/resource/content.jpg", "startup/resource/content.png", "startup/resource/content.webp"),
    # Kelee's Jin10Data and ShuQiCenterReader identify real children of the
    # existing feed prefixes. They cannot generate a rule without that feed.
    ("jad-api.jin10.com", "ad"): ("ad", r"ad\d/"),
    ("ocean.shuqireader.com", "api/route/iosReadPage/ad.+"): ("api/route/iosReadPage/adV2",),
    ("api.zcool.com.cn", ".*common/open-screen"): ("common/open-screen", r"v\d.\d.\d/common/open-screen"),
    ("appgw.ddpai.com", "ad/list.*"): ("ad/list",),
    ("magev6.if.qidian.com", "argus/api/v4/client/getsplashscreen?"): ("argus/api/v4/client/getsplashscreen",),
    ("mobileapi.xiamenair.com", "mobile-starter/.+/getStartAD"): (r"mobile-starter/\w+/getStartAD",),
    ("app.c.nf.migu.cn", ".*column/startup-pic"): ("column/startup-pic",),
    ("app.c.nf.migu.cn", ".*column/start-up-pic"): ("column/start-up-pic",),
    ("newsuperapp.ftms.com.cn", "app-bff/.*openScreenPicture"): ("app-bff/openScreenPicture",),
    ("pan.baidu.com", r"buy/ad/conf\?.*type=splashMode"): (r"buy/ad/conf\?type=splashMode",),
    ("api.douban.com", r"b.*/common_ads\?.*"): (r"b\w+/common_ads\?",),
    ("e.dangdang.com", r"media/api.+\?action=getDeviceStartPage"): (r"media/api\w+\?action=getDeviceStartPage",),
    ("api.xiaoheihe.cn", ".*get_ads_info"): ("get_ads_info",),
    ("ad.lofter.com", ".*yitou/madr"): ("yitou/madr",),
    ("zt-app.go189.cn", "zt-app/welcome/.*?Animation"): ("zt-app/welcome/Animation",),
    ("www.ctm.net", "crm_api/.*advertise"): ("crm_api/advertise",),
    ("tb1.bdstatic.com", "tb/cms/ngmis/adsense/*.jpg"): ("tb/cms/ngmis/adsense.jpg",),
    ("device-box.onethingpcs.com", ".+/adConf"): (r"\w+/adConf",),
    ("images.client.vip.xunlei.com", ".+?/advert/"): (r"\w+/advert/",),
    ("games.mobileapi.hupu.com", ".+?/interfaceAd/"): (r"\d/\d.\d.\d+/interfaceAd/",),
    ("games.mobileapi.hupu.com", ".+?/interfaceAdMonitor/"): (r"\d/\d.\d.\d+/interfaceAdMonitor/",),
    ("goblin.hupu.com", ".+/interfaceAd/getOther"): (
        r"\d/\d.\d.\d+/interfaceAd/getOther/v\d", r"\d/\d.\d.\d+/interfaceAd/getOther/batch"),
}


def project(pattern: str, permitted: set[str]) -> Iterator[tuple[str, str, str, str]]:
    if (len(pattern) > 512 or not pattern.isascii() or not pattern.isprintable()
            or re.search(r"\\\\|\\\.[?+*{]", pattern)):
        return
    # Bare dots in the feeds are often missing escapes (e.g. client.action).
    # Always narrow to literal dots. Re-emit only tokens understood below.
    value = re.sub(r"\\([/_.=:-])", r"\1", pattern)
    value = value.replace("(?>GetAD|ADLog)", "(GetAD|ADLog)").replace(
        "(?>splash_ad|ad_urls)", "(splash_ad|ad_urls)")
    m = re.fullmatch(r"\^?(https\??|http|http\[s\]\?)://(.+)", value)
    if not m:
        return
    scheme = m[1].replace("[s]", "s")
    for branch in alternatives(m[2]):
        authority, _, path = branch.partition("/")
        port = ""
        pm = PORT.search(authority)
        if pm:
            port = pm[0]
            if not valid_port(port):
                continue
            authority = authority[:pm.start()]
        if not path:
            continue
        names = (SPECIAL[branch],) if branch in SPECIAL else SCOPED.get(authority, (authority,))
        for h in names:
            cleartext = HTTP_ONLY.get(h)
            if cleartext:
                if scheme != cleartext.source_scheme or port:
                    continue
            elif h not in permitted:
                continue
            if path.startswith("/") and (h != "api.hengdianfilm.com" or path not in CINEMA_SLOTS):
                continue
            for p in NARROW.get((h, path), (path,)):
                if p.endswith(r"\?.*"):
                    p = p[:-2]
                if p.endswith("/*"):
                    # Regex /* repeats the slash, it is not a glob over path components.
                    p = p[:-2]
                if p.endswith(("/.+.jpg", "/.*.jpg", "/.*.png", "/.*.jpeg", "/.*.gif")):
                    p = p.replace("/.*.", r"/\w+.").replace("/.+.", r"/\w+.")
                if p.endswith("/.+"):
                    p = p[:-2] + r"\w+"
                if cleartext and p not in cleartext.paths:
                    continue
                if safe_path(p):
                    yield h, "http" if cleartext else scheme, port, p


# Closed list of fixed-width asset identifiers, not a general regex grammar.
ASSET_TOKENS = {"[0-9]{3}": 3, "[0-9]{5}": 5, "[0-9]{11}": 11,
                "[a-f0-9]{30}": 30, "[a-z0-9]{32}": 32}


def asset_sample(path: str) -> str:
    for token, width in ASSET_TOKENS.items():
        path = path.replace(token, "1" * width)
    return path


def safe_path(path: str) -> bool:
    if path in CINEMA_SLOTS.values():
        return True
    simple = re.sub(r"\\[dw](?:\+|\{2\})?|\[0-9\]\+|\\\?", "X", asset_sample(path))
    return bool(re.fullmatch(r"[A-Za-z0-9_./%&=!:,-]{2,}\$?", simple)
                and not path.startswith((".", "/")) and ".." not in path and "//" not in path)


def render_path(path: str, allow_slash: bool = True) -> str:
    if not safe_path(path):
        raise ValueError("Unsupported path")
    value = path.replace(".", r"\.").replace(r"\d", "[0-9]").replace(r"\w", "[a-zA-Z0-9_]")
    if path == r"client/marketing/banner/v7\?position_types=100":
        return value + r"(?:&store_id=[0-9]+)?$"
    if value.endswith("$"):
        return value
    # An explicit query on the source always stays mandatory. Limit the last
    # parameter or value instead of matching its neighbours by prefix.
    if r"\?" in value:
        query = value.partition(r"\?")[2]
        if not query or query.endswith(("=", "/", "&")):
            return value
        return value + (r"(?:&|$)" if "=" in query.split("&")[-1] else r"(?:[=&]|$)")
    if not allow_slash:
        return value + r"(?:\?|$)"
    if path.startswith("gw/mtop."):
        version = r"[0-9]+(?:\.[0-9]+)?/?"
        if value.endswith("/"):
            return value + f"(?:{version})?" + r"(?:\?|$)"
        return value + f"(?:/(?:{version})?)?" + r"(?:\?|$)"
    if value.endswith("/"):
        # A reviewed ad directory may contain a version, placement ID or asset.
        # Known named API children need independent approval and their own reply.
        return value + r"(?:(?:v?[0-9]+|[A-Za-z0-9_-]+\.(?:png|jpe?g|webp|gif|json))/?)?(?:\?|$)"
    return value + r"/?(?:\?|$)"


@dataclass
class Feed:
    hosts: set[str]
    entries: list[Entry]
    counts: Counter


def parse(name: str, data: bytes, ceiling: set[str]) -> Feed:
    if not data or len(data) > LIMIT or b"\0" in data:
        raise ValueError(f"Bad input size or encoding for {name}")
    # Both sources end in a long MITM line. A cut after a valid-looking name
    # would otherwise look like a legitimate removal of the final few hosts.
    if not data.endswith(b"\n"):
        raise ValueError(f"Unterminated input for {name}")
    section = ""
    sections = set()
    declared = None
    rules = []
    counts = Counter()
    for i, raw in enumerate(data.decode("utf-8-sig").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        if line.startswith("["):
            section = line[1:-1].lower()
            if not re.fullmatch(r"\[[a-zA-Z ]+\]", line) or section in sections:
                raise ValueError(f"Ambiguous section in {name}:{i}")
            sections.add(section)
            continue
        if section == "mitm":
            header = re.fullmatch(r"hostname\s*=\s*%APPEND%\s+(.+)", line, re.I)
            if not header or declared is not None:
                raise ValueError(f"Unexpected host declaration in {name}:{i}")
            declared = [x.strip().lower() for x in header[1].split(",")]
            if not all(re.fullmatch(r"[-a-z0-9*?.]+(?::[0-9]{1,5})?", h)
                       and "." in h and ".." not in h for h in declared):
                raise ValueError(f"Malformed host list in {name}")
        if section in {"url rewrite", "map local", "rule"} and len(line) > 16384:
            raise ValueError(f"Oversize statement in {name}:{i}")
        item = extract(section, line)
        if item:
            pattern, reply = item
            if (name, pattern) == KNOWN_BAD:
                counts["known_invalid"] += 1
                continue
            if len(pattern) > 512:
                raise ValueError(f"Oversize URL expression in {name}:{i}")
            try:
                re.compile(pattern)  # syntax check only; never run a feed regex
            except (re.error, OverflowError, RecursionError):
                raise ValueError(f"Invalid URL expression in {name}:{i}") from None
            rules.append((i, pattern, reply))
            counts[section] += 1
        elif section in {"url rewrite", "map local"}:
            # Recognizable redirects and custom data are unsupported, never executed.
            # A broken reject or an unrecognized format must stop the refresh.
            redirect = section == "url rewrite" and re.fullmatch(r"\S+\s+\S+\s+(?:30[1278]|header)", line)
            payload = section == "map local" and re.fullmatch(
                r'\S+\s+data-type=(?:text|base64|file)\s+data=".*"(?:\s+.*)?', line)
            if not (redirect or payload):
                raise ValueError(f"Unrecognized {section} statement in {name}:{i}")
            counts["ignored_action"] += 1
        elif not section or (section == "rule" and line.upper().startswith("URL-REGEX")):
            raise ValueError(f"Unrecognized statement in {name}:{i}")
    if not declared or not rules or section != "mitm" or not {"rule", "url rewrite", "map local"} <= sections:
        raise ValueError(f"Missing or ambiguous sections in {name}")
    counts["declared"] = len(set(declared))
    hosts = (set(declared) & ceiling) - HTTP_ONLY.keys()
    for exclusion in declared:
        if exclusion.startswith("-"):
            if not HOST_NAME.fullmatch(exclusion[1:]):
                raise ValueError(f"Ambiguous MITM exclusion in {name}")
            hosts.discard(exclusion[1:])
    entries = []
    for number, pattern, reply in rules:
        for parts in project(pattern, hosts):
            entries.append(Entry(*parts, reply, name, number))
    return Feed(hosts, entries, counts)


# Locally reviewed HTTPS conditions. Cross-check only against Kelee's BaiduNetDisk,
# SF-Express, iReader, iReaderDejian, SevenCat, PuPuMall, GuideRank, YiKaoBang
# and Taopiaopiao request filters. No third feed, response filter or script.
LOCAL_ROUTES = (
    ("pan.baidu.com", r"rest/\d.\d/pcs/adv\?", "ad"),
    ("ccsp-egmas.sf-express.com", "cx-app-base/base/app/ad/", "extra"),
    ("webboot.zhangyue.com", "zyapi/bookstore/ad/", "ad"),
    ("webboot.zhangyue.com", "bookstore/ad/", "ad"),
    ("ih2.ireader.com", "bookstore/ad/", "ad"),
    ("dj.palmestore.com", "zyapi/bookstore/ad/", "extra"),
    ("api-cfg.wtzw.com", r"v\d/splash/", "extra"),
    ("j1.pupuapi.com", r"client/marketing/banner/v7\?position_types=100", "extra"),
    ("zone.guiderank-app.com", "guiderank-web/app/popUpAdCollection/getActiveCollection.do", "extra"),
    ("api.yikaobang.com.cn", r"index.php/client/main/ads\?", "extra"),
    ("acs.m.taobao.com", "gw/mtop.film.mtopindependentadvertiseapi.queryadvertise/", "extra"),
    ("acs.m.taobao.com", "gw/mtop.film.mtopitemadvertiseapi.queryadvertise/", "extra"),
)


def route_kind(e: Entry, policy: dict[str, dict[str, str]]) -> str | None:
    scope = HTTP_ONLY.get(e.host)
    if scope:
        if e.scheme == "http" and not e.port and e.path in scope.paths:
            return scope.kind
        raise ValueError(f"Unexpected cleartext scope on {e.host}")
    return policy.get(e.host, {}).get(e.family)


def choose(feeds: dict[str, Feed], policy: dict[str, dict[str, str]], stats: Counter) -> list[tuple[Entry, str]]:
    # Resolve each protocol independently. A first HTTPS-only response cannot
    # silently override a later HTTP rule or be shadowed by an optional scheme.
    by_path = defaultdict(dict)
    evidence = defaultdict(set)
    kinds = {}
    for name in SOURCES:
        for e in feeds[name].entries:
            if e.source != name or (e.host not in HTTP_ONLY and e.host not in feeds[name].hosts):
                raise ValueError(f"Undeclared route in {name}:{e.line}")
            kind = route_kind(e, policy)
            if not kind:
                stats["not reviewed"] += 1
                continue
            key = e.host, e.port, e.path
            kinds[key] = kind
            evidence[e.host, e.family].add(name)
            schemes = ("https", "http") if e.scheme == "https?" else (e.scheme,)
            known = by_path[key]
            earlier = [known[s] for s in schemes if s in known]
            if earlier:
                stats["overlap"] += 1
                if any(prev.reply != e.reply for prev in earlier):
                    stats["reply conflict"] += 1
            for s in schemes:
                known.setdefault(s, e)
    selected = []
    for (host, port, path), origins in by_path.items():
        if len(origins) == 2 and origins["https"].reply == origins["http"].reply:
            origins = {"https?": origins["https"]}
        for scheme, e in origins.items():
            kind = kinds[host, port, path]
            if kind == "dual" and len(evidence[host, e.family]) < 2:
                kind = "extra"
            # Avoid treating an endpoint and the independently supplied directory
            # as two competing replies to the same trailing-slash request.
            sibling = (host, port, path + "/") in by_path
            selected.append((replace(e, scheme=scheme, allow_slash=not sibling), kind))
    # Specific actions before directory fallbacks. Always resolve the same
    # request the same way in both tiers, including protocol overlaps.
    selected.sort(key=lambda pair: (pair[0].host, -len(pair[0].path), pair[0].path, pair[0].port))
    declared = set.union(*(feed.hosts for feed in feeds.values()))
    for host, path, kind in LOCAL_ROUTES:
        if host not in policy or host not in declared or (host, "", path) in by_path:
            raise ValueError(f"Local scope or overlap requires review on {host}")
        reply = "reject" if host == "j1.pupuapi.com" else "reject-dict"
        selected.append((Entry(host, "https", "", path, reply, "local", 0), kind))
    selected.sort(key=lambda pair: pair[1] not in LITE)
    # A literal API version is redundant if the same reviewed endpoint is
    # already served by a single-digit version expression on that protocol.
    broad = {(e.host, e.port, e.path, e.scheme): e for e, _ in selected if r"\d" in e.path}
    result = []
    for e, kind in selected:
        wider = re.sub(r"(?i)(^|/)(v)[0-9](?=/|$)", r"\1\2\\d", e.path)
        covering = broad.get((e.host, e.port, wider, e.scheme)) or broad.get((e.host, e.port, wider, "https?"))
        if wider != e.path and covering:
            stats["version overlap"] += 1
            if covering.reply != e.reply:
                stats["version conflict"] += 1
            continue
        result.append((e, kind))
    return result


def render(name: str, entries: list[Entry], inputs: dict[str, bytes]) -> str:
    lines = [
        "# AUTO-GENERATED. DO NOT EDIT. See scripts/generate_advertising_lite.py.",
        "# Adapted URL rules only. fmz200/wool_scripts (GPL-3.0) and ddgksf2013 via Walvez.",
    ]
    for source, url in SOURCES.items():
        lines.append(f"# {url} sha256={hashlib.sha256(inputs[source]).hexdigest()}")
    desc = "开屏及明确广告接口" if name == "AdvertisingLite" else "开屏、广告接口、推广弹窗、横幅、广告素材与广告统计"
    lines += [
        "name: " + name,
        f"description: {desc}，仅本地响应。与另一版去广告模块择一启用。域名过滤由 AdBlockLite 独立控制。",
        "rewrites:",
    ]
    for e in entries:
        lines.append("  - match: " + json.dumps(e.pattern))
        lines.append("    actions: " + json.dumps([{"respond": REPLIES[e.reply]}]))
    lines.extend(["mitm:", "  hostnames:", "    includes:"])
    lines.extend("      - " + h for h in sorted({e.host for e in entries if e.scheme != "http"}))
    return "\n".join(lines) + "\n"


# Check independent stages so a large feed cannot mask a truncated second feed,
# a parser regression, or a change to the distribution of approved rules.
FEED_LIMITS = {
    "blockAds.module": {
        "url rewrite": (480, 620), "map local": (750, 950), "rule": (12, 35),
        "declared": (910, 1120), "eligible": (595, 680), "projected": (940, 1140),
        "ignored_action": (0, 26), "known_invalid": (0, 1),
    },
    "StartUpAds_Selected.sgmodule": {
        "url rewrite": (425, 535), "map local": (1, 16), "rule": (0, 10),
        "declared": (410, 525), "eligible": (275, 335), "projected": (350, 450),
        "ignored_action": (0, 8),
    },
}
OUTPUT_LIMITS = {
    "AdvertisingFull": {"rules": (584, 620), "hosts": (388, 410), "promo": (47, 54),
                        "blockAds.module": (455, 495), "StartUpAds_Selected.sgmodule": (105, 134)},
    "AdvertisingLite": {"rules": (364, 390), "hosts": (272, 290),
                        "blockAds.module": (280, 315), "StartUpAds_Selected.sgmodule": (65, 88)},
}
REQUIRED = (
    "https://api.douban.com/v2/app_ads/splash?x=1",
    "https://t-dsp.pinduoduo.com/dspcb/i/mrk_union",
    "https://cloud.189.cn/include/splash/",
    "https://bbs-api.miyoushe.com/apihub/api/getAppSplash",
    "https://api.taou.com/sdk/global/splash_ad",
)
PROTECTED = (
    "https://api.douban.com/v2/app_ads/splashing",
    "https://app.ceair.com/customize/security/update",
    "https://cdn.wup.huya.com/launch/queryHttpDns",
    "https://api.xiaoyuzhoufm.com/v1/search/get",
    "https://j1.pupuapi.com/client/member_card/index/my",
    "https://j1.pupuapi.com/client/assets/discount/order",
    "https://api.m.jd.com/client.action?functionId=start",
    "https://m.ctrip.com/restapi/soa2/13916/tripAds",
    "https://home.mi.com/cgi-op/api/v1/recommendation/myTab",
    "https://api.kmovie.gifshow.com/rest/n/kmovie/app/resource",
    "https://gw-passenger.01zhuanche.com/gw-passenger/zhuanche-passenger-token/leachtoken/webservice/homepage/login",
    "https://magev6.if.qidian.com/argus/api/v1/bookshelf/refresh",
    "https://res.pizzahut.com.cn/CRM/phad/member/app/member",
    "https://s3plus.meituan.net/v1/mss_1/waimai-alita/1.zip",
    "https://x.seeyouyima.com/adx/staticstics?probe=1",
    "https://go.babytree.com/go_tool/api/feeding_record/get_home_banner_info",
    "https://hweb-manager.huazhu.com/notice/getAppPopupNotifyAlert?order=1",
)


def bounds(label: str, counts: Counter, limits: dict[str, tuple[int, int]]) -> None:
    for key, (lo, hi) in limits.items():
        if not lo <= counts[key] <= hi:
            raise ValueError(f"{label}: {key}={counts[key]}, expected {lo}..{hi}")


def check_examples(entries: list[Entry]) -> None:
    """One concrete request per protocol per rewrite, plus query and slash boundaries."""
    routes = defaultdict(list)
    for e in entries:
        routes[e.host].append(re.compile(e.pattern))
    for e in entries:
        path = asset_sample(e.path).removesuffix("$").replace(r"\?", "?")
        path = re.sub(r"(?:\\[dw]|\[0-9\])\{2\}", "11", path)
        path = re.sub(r"(?:\\[dw]|\[0-9\])\+?", "1", path)
        for scheme in ("https", "http") if e.scheme == "https?" else (e.scheme,):
            url = f"{scheme}://{e.host}{e.port}/{path}"
            if not re.search(e.pattern, url):
                raise ValueError(f"Unreachable route on {e.host}")
            for suffix in ("", "?probe=1", "/", "item.jpg"):
                if sum(bool(rx.search(url + suffix)) for rx in routes[e.host]) > 1:
                    raise ValueError(f"Overlapping responses on {e.host}")


def validate(name: str, entries: list[Entry], policy: dict[str, dict[str, str]]) -> None:
    hosts = {e.host for e in entries if e.scheme != "http"}
    counts = Counter(e.source for e in entries)
    counts.update(rules=len(entries), hosts=len(hosts))
    counts["promo"] = sum(route_kind(e, policy) == "promo" for e in entries)
    bounds(name, counts, OUTPUT_LIMITS[name])
    local = {(h, path) for h, path, kind in LOCAL_ROUTES if name == "AdvertisingFull" or kind in LITE}
    if counts["local"] != len(local) or not hosts <= policy.keys() or hosts.intersection(HTTP_ONLY):
        raise ValueError(f"{name}: unexpected local rules or MITM expansion")
    seen = set()
    hits = Counter()
    for e in entries:
        if e.source == "local":
            valid = (e.host, e.path) in local and e.scheme == "https" and not e.port
        else:
            kind = route_kind(e, policy)
            valid = (kind in (LITE if name == "AdvertisingLite" else KINDS)
                     and not (kind == "promo" and e.reply == "reject-img"))
        is_bubble = (e.host == "mall.meituan.com" and e.path == "api/c/homepage/bubble/operate/info")
        if is_bubble or e.reply == "code-zero":
            valid = (valid and is_bubble and e.reply == "code-zero" and name == "AdvertisingFull"
                     and e.source == "blockAds.module" and not e.port)
        if (not valid or not HOST_NAME.fullmatch(e.host) or e.scheme not in {"http", "https", "https?"}
                or (e.port and not valid_port(e.port)) or e.reply not in REPLIES
                or (name == "AdvertisingLite" and e.reply == "reject-img")
                or (e.source != "local" and e.source not in SOURCES)):
            raise ValueError(f"{name}: unapproved rewrite for {e.host}")
        pattern = e.pattern
        if pattern in seen:
            raise ValueError(f"{name}: duplicate rewrite for {e.host}")
        seen.add(pattern)
        rx = re.compile(pattern)
        hits.update(url for url in REQUIRED + PROTECTED if rx.search(url))
    check_examples(entries)
    if hits != Counter(REQUIRED):
        raise ValueError(f"{name}: required or protected path regression")
    print(f"{name}: {dict(counts)}")


def review_routes(feeds: dict[str, Feed], policy: dict[str, dict[str, str]]) -> None:
    """Show upstream line numbers for human review, without echoing remote payloads."""
    present = set()
    for source, feed in feeds.items():
        pending = set()
        for e in feed.entries:
            if e.host in HTTP_ONLY:
                present.add((e.host, e.path))
                continue
            present.add((e.host, e.family))
            if e.family not in policy[e.host]:
                pending.add((e.line, e.host))
        for line, host in sorted(pending):
            print(f"unapproved {source}:{line} {host}")
    for host, scope in HTTP_ONLY.items():
        for path in scope.paths:
            if (host, path) not in present:
                print(f"absent HTTP {host} {path}")
    for host, families in policy.items():
        for family in sorted(families):
            if (host, family) not in present:
                print(f"absent {host} {family}")


def build(inputs: dict[str, bytes], review: bool = False) -> dict[str, bytes]:
    if inputs.keys() != SOURCES.keys():
        raise ValueError("Both advertising feeds are required")
    policy = load_policy()
    feeds = {}
    for source in SOURCES:
        feed = parse(source, inputs[source], set(policy))
        feed.counts.update(eligible=len(feed.hosts), projected=len(feed.entries))
        print(f"{source}: {dict(feed.counts)}")
        bounds(source, feed.counts, FEED_LIMITS[source])
        feeds[source] = feed
    if review:
        review_routes(feeds, policy)
    stats = Counter()
    selected = choose(feeds, policy, stats)
    print(f"Review: {dict(stats)}")
    full = [e for e, _ in selected]
    lite = [e for e, kind in selected if kind in LITE]
    if not lite or full[:len(lite)] != lite or len(lite) >= len(full):
        raise ValueError("Lite must be a proper ordered prefix of Full")
    outputs = {}
    for name, entries in zip(TIERS, (full, lite), strict=True):
        validate(name, entries, policy)
        outputs[name + ".yaml"] = render(name, entries, inputs).encode("utf-8")
    return outputs


def install(directory: Path, files: dict[str, bytes]) -> None:
    """Stage the pair on the destination filesystem and roll back a failed replace."""
    directory.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=directory, prefix=".ads-") as tmp:
        pending = []
        for name, data in files.items():
            path = directory / name
            if path.is_symlink():
                raise ValueError(f"Refusing to overwrite symlink {path}")
            backup = None
            if path.exists():
                previous = path.read_bytes()
                if previous == data:
                    continue
                backup = Path(tmp, name + ".old")
                backup.write_bytes(previous)
            staged = Path(tmp, name)
            staged.write_bytes(data)
            pending.append((path, staged, backup))
        installed = []
        try:
            for path, staged, backup in pending:
                staged.replace(path)
                installed.append((path, backup))
        except BaseException:
            for path, backup in reversed(installed):
                if backup is None:
                    path.unlink(missing_ok=True)
                else:
                    backup.replace(path)
            raise


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("Refusing a redirected advertising feed")


def read_inputs(snapshot: Path, offline: bool) -> dict[str, bytes]:
    inputs = {}
    for name, url in SOURCES.items():
        if offline:
            with (snapshot / name).open("rb") as stream:
                inputs[name] = stream.read(LIMIT + 1)
        else:
            with build_opener(NoRedirect).open(url, timeout=35) as response:
                if response.geturl() != url or response.status != 200:
                    raise ValueError(f"Unexpected response for {name}")
                inputs[name] = response.read(LIMIT + 1)
                length = response.getheader("Content-Length")
                if length is not None and int(length) != len(inputs[name]):
                    raise ValueError(f"Incomplete response for {name}")
    return inputs


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", type=Path, required=True, help="directory for both upstream inputs")
    parser.add_argument("--offline", action="store_true", help="use only the supplied snapshot")
    parser.add_argument("--check", action="store_true", help="compare both modules without replacing them")
    parser.add_argument("--review", action="store_true", help="list unapproved source lines and absent approvals")
    parser.add_argument("--output-dir", type=Path, default=OUTPUT, help="destination directory for both modules")
    args = parser.parse_args()
    data = read_inputs(args.snapshot, args.offline)
    outputs = build(data, args.review)
    if args.check:
        for name, expected in outputs.items():
            path = args.output_dir / name
            if not path.is_file() or path.read_bytes().replace(b"\r\n", b"\n") != expected:
                raise SystemExit(f"{name} is out of date")
    if not args.offline:
        install(args.snapshot, data)
    if not args.check:
        install(args.output_dir, outputs)


if __name__ == "__main__":
    main()

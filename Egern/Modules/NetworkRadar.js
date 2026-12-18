/**
 * 网络诊断雷达 — Egern 原生 Widget DSL。
 * 同时显示直连与代理的地址、请求耗时和每项服务的探测依据。
 * 出口信息来自同一响应；服务标记表示 HTTP 探测，不承诺播放或账号可用。
 */
const CACHE_KEY = 'NetworkRadar.v2.3';
const SERVICE_NAMES = { NF: 'Netflix', DP: 'Disney+', TK: 'TikTok', GPT: 'ChatGPT', CL: 'Claude', GM: 'Gemini' };
const SERVICE_IDS = Object.keys(SERVICE_NAMES);
const UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36';
const C = {
  bg: { light: '#FAFCFE', dark: '#101923' }, ink: { light: '#122438', dark: '#F1F6FC' },
  dim: { light: '#51677C', dark: '#A4B7CA' }, surface: { light: '#EAF0F6', dark: '#1D2B3B' },
  track: { light: '#C8D4E0', dark: '#405269' },
  local: { light: '#1463BA', dark: '#80BCFF' }, proxy: { light: '#00786E', dark: '#54E0CE' },
  green: { light: '#13764B', dark: '#68E3A5' }, amber: { light: '#915004', dark: '#FFCB74' },
  red: { light: '#BB303C', dark: '#FF959F' }, region: { light: '#6942AC', dark: '#C2A8FF' },
};
function clean(value, max = 120) {
  return typeof value === 'string' ? value.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, max) : '';
}
function ipAddress(value) {
  const ip = clean(value, 64);
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return ip.split('.').every(p => Number(p) <= 255) ? ip : '';
  if (!/^[\da-f:]+$/i.test(ip) || !ip.includes(':') || ip.includes(':::')) return '';
  const halves = ip.split('::'), parts = ip.split(':').filter(Boolean);
  if (halves.length > 2 || halves.some(h => h && !/^[\da-f]{1,4}(:[\da-f]{1,4})*$/i.test(h))) return '';
  if (halves.length === 1 ? parts.length !== 8 || ip.startsWith(':') || ip.endsWith(':') : parts.length >= 8) return '';
  return ip.toLowerCase();
}
// ISO 3166-1 alpha-3 → alpha-2. The widget runs offline against cached service
// results too. Taking the first two letters would confuse AUT (AT) with AUS (AU).
const ALPHA2 = {
  ABW: 'AW', AFG: 'AF', AGO: 'AO', AIA: 'AI', ALA: 'AX', ALB: 'AL', AND: 'AD', ARE: 'AE', ARG: 'AR',
  ARM: 'AM', ASM: 'AS', ATA: 'AQ', ATF: 'TF', ATG: 'AG', AUS: 'AU', AUT: 'AT', AZE: 'AZ', BDI: 'BI',
  BEL: 'BE', BEN: 'BJ', BES: 'BQ', BFA: 'BF', BGD: 'BD', BGR: 'BG', BHR: 'BH', BHS: 'BS', BIH: 'BA',
  BLM: 'BL', BLR: 'BY', BLZ: 'BZ', BMU: 'BM', BOL: 'BO', BRA: 'BR', BRB: 'BB', BRN: 'BN', BTN: 'BT',
  BVT: 'BV', BWA: 'BW', CAF: 'CF', CAN: 'CA', CCK: 'CC', CHE: 'CH', CHL: 'CL', CHN: 'CN', CIV: 'CI',
  CMR: 'CM', COD: 'CD', COG: 'CG', COK: 'CK', COL: 'CO', COM: 'KM', CPV: 'CV', CRI: 'CR', CUB: 'CU',
  CUW: 'CW', CXR: 'CX', CYM: 'KY', CYP: 'CY', CZE: 'CZ', DEU: 'DE', DJI: 'DJ', DMA: 'DM', DNK: 'DK',
  DOM: 'DO', DZA: 'DZ', ECU: 'EC', EGY: 'EG', ERI: 'ER', ESH: 'EH', ESP: 'ES', EST: 'EE', ETH: 'ET',
  FIN: 'FI', FJI: 'FJ', FLK: 'FK', FRA: 'FR', FRO: 'FO', FSM: 'FM', GAB: 'GA', GBR: 'GB', GEO: 'GE',
  GGY: 'GG', GHA: 'GH', GIB: 'GI', GIN: 'GN', GLP: 'GP', GMB: 'GM', GNB: 'GW', GNQ: 'GQ', GRC: 'GR',
  GRD: 'GD', GRL: 'GL', GTM: 'GT', GUF: 'GF', GUM: 'GU', GUY: 'GY', HKG: 'HK', HMD: 'HM', HND: 'HN',
  HRV: 'HR', HTI: 'HT', HUN: 'HU', IDN: 'ID', IMN: 'IM', IND: 'IN', IOT: 'IO', IRL: 'IE', IRN: 'IR',
  IRQ: 'IQ', ISL: 'IS', ISR: 'IL', ITA: 'IT', JAM: 'JM', JEY: 'JE', JOR: 'JO', JPN: 'JP', KAZ: 'KZ',
  KEN: 'KE', KGZ: 'KG', KHM: 'KH', KIR: 'KI', KNA: 'KN', KOR: 'KR', KWT: 'KW', LAO: 'LA', LBN: 'LB',
  LBR: 'LR', LBY: 'LY', LCA: 'LC', LIE: 'LI', LKA: 'LK', LSO: 'LS', LTU: 'LT', LUX: 'LU', LVA: 'LV',
  MAC: 'MO', MAF: 'MF', MAR: 'MA', MCO: 'MC', MDA: 'MD', MDG: 'MG', MDV: 'MV', MEX: 'MX', MHL: 'MH',
  MKD: 'MK', MLI: 'ML', MLT: 'MT', MMR: 'MM', MNE: 'ME', MNG: 'MN', MNP: 'MP', MOZ: 'MZ', MRT: 'MR',
  MSR: 'MS', MTQ: 'MQ', MUS: 'MU', MWI: 'MW', MYS: 'MY', MYT: 'YT', NAM: 'NA', NCL: 'NC', NER: 'NE',
  NFK: 'NF', NGA: 'NG', NIC: 'NI', NIU: 'NU', NLD: 'NL', NOR: 'NO', NPL: 'NP', NRU: 'NR', NZL: 'NZ',
  OMN: 'OM', PAK: 'PK', PAN: 'PA', PCN: 'PN', PER: 'PE', PHL: 'PH', PLW: 'PW', PNG: 'PG', POL: 'PL',
  PRI: 'PR', PRK: 'KP', PRT: 'PT', PRY: 'PY', PSE: 'PS', PYF: 'PF', QAT: 'QA', REU: 'RE', ROU: 'RO',
  RUS: 'RU', RWA: 'RW', SAU: 'SA', SDN: 'SD', SEN: 'SN', SGP: 'SG', SGS: 'GS', SHN: 'SH', SJM: 'SJ',
  SLB: 'SB', SLE: 'SL', SLV: 'SV', SMR: 'SM', SOM: 'SO', SPM: 'PM', SRB: 'RS', SSD: 'SS', STP: 'ST',
  SUR: 'SR', SVK: 'SK', SVN: 'SI', SWE: 'SE', SWZ: 'SZ', SXM: 'SX', SYC: 'SC', SYR: 'SY', TCA: 'TC',
  TCD: 'TD', TGO: 'TG', THA: 'TH', TJK: 'TJ', TKL: 'TK', TKM: 'TM', TLS: 'TL', TON: 'TO', TTO: 'TT',
  TUN: 'TN', TUR: 'TR', TUV: 'TV', TWN: 'TW', TZA: 'TZ', UGA: 'UG', UKR: 'UA', UMI: 'UM', URY: 'UY',
  USA: 'US', UZB: 'UZ', VAT: 'VA', VCT: 'VC', VEN: 'VE', VGB: 'VG', VIR: 'VI', VNM: 'VN', VUT: 'VU',
  WLF: 'WF', WSM: 'WS', YEM: 'YE', ZAF: 'ZA', ZMB: 'ZM', ZWE: 'ZW',
};
function country(value) {
  const code = clean(value).toUpperCase();
  if (/^[A-Z]{2}$/.test(code)) return code;
  return ALPHA2[code] || '';
}

const REGION_NAMES = {
  US: '美国', CA: '加拿大', CN: '中国', HK: '香港', MO: '澳门', TW: '台湾', JP: '日本', KR: '韩国',
  SG: '新加坡', MY: '马来西亚', TH: '泰国', VN: '越南', IN: '印度', PH: '菲律宾', ID: '印尼',
  GB: '英国', DE: '德国', FR: '法国', NL: '荷兰', CH: '瑞士', RU: '俄罗斯', IT: '意大利',
  AU: '澳大利亚', NZ: '新西兰', BR: '巴西', TR: '土耳其', AE: '阿联酋',
};
const CITY_NAMES = {
  'US:los angeles': '洛杉矶', 'US:san jose': '圣何塞', 'US:san francisco': '旧金山', 'US:seattle': '西雅图',
  'US:new york': '纽约', 'US:new york city': '纽约', 'US:chicago': '芝加哥', 'US:houston': '休斯敦',
  'US:dallas': '达拉斯', 'US:miami': '迈阿密', 'US:las vegas': '拉斯维加斯', 'US:ashburn': '阿什本',
  'US:atlanta': '亚特兰大', 'US:fremont': '弗里蒙特', 'US:santa clara': '圣克拉拉', 'US:phoenix': '凤凰城',
  'US:portland': '波特兰', 'US:boston': '波士顿', 'US:washington': '华盛顿', 'US:honolulu': '檀香山',
  'CA:toronto': '多伦多', 'CA:vancouver': '温哥华', 'CA:montreal': '蒙特利尔',
  'JP:tokyo': '东京', 'JP:osaka': '大阪', 'JP:nagoya': '名古屋', 'JP:yokohama': '横滨',
  'KR:seoul': '首尔', 'KR:incheon': '仁川', 'TW:taipei': '台北', 'TW:new taipei': '新北',
  'TW:taichung': '台中', 'TW:kaohsiung': '高雄', 'HK:hong kong': '香港', 'HK:kowloon': '九龙',
  'SG:singapore': '新加坡', 'MO:macau': '澳门', 'TH:bangkok': '曼谷', 'MY:kuala lumpur': '吉隆坡',
  'GB:london': '伦敦', 'DE:frankfurt': '法兰克福', 'DE:frankfurt am main': '法兰克福',
  'FR:paris': '巴黎', 'NL:amsterdam': '阿姆斯特丹', 'AU:sydney': '悉尼', 'AU:melbourne': '墨尔本',
};
function exitLocation(info) {
  const name = clean(info.country), city = clean(info.city).replace(/\s+/g, ' ');
  const cc = country(info.countryCode) || country(name) || (/^United States(?: of America)?$/i.test(name) ? 'US' : '');
  const region = REGION_NAMES[cc] || cc || name;
  const place = CITY_NAMES[cc + ':' + city.toLowerCase()] || city;
  const location = [region, place === region || city === name ? '' : place].filter(Boolean).join(' · ');
  return { cc, location };
}
function ipv4Address(value) { const ip = ipAddress(value); return ip && !ip.includes(':') ? ip : ''; }
function asn(value) { const s = String(value || '').replace(/^AS/i, ''); return /^\d{1,10}$/.test(s) ? `AS${s}` : ''; }
function carrier(value) {
  const s = clean(value);
  if (/cmcc|cmnet|china mobile|移动/i.test(s)) return '中国移动';
  if (/chinanet|china telecom|电信/i.test(s)) return '中国电信';
  if (/unicom|cncgroup|联通/i.test(s)) return '中国联通';
  if (/china broadnet|广电/i.test(s)) return '中国广电';
  return s || '未知';
}
function numberOption(value, fallback, min, max) {
  if (value === undefined || String(value).trim() === '') return fallback;
  const n = Number(value);
  return Number.isFinite(n) ? Math.max(min, Math.min(max, Math.round(n))) : fallback;
}
function network(ctx) {
  const d = ctx.device || {}, legacy = ctx.network?.v4 || {};
  const wifi = clean(d.wifi?.ssid), radio = clean(d.cellular?.radio);
  const label = wifi || ({ LTE: '4G', NR: '5G', NRNSA: '5G', WCDMA: '3G' }[radio.toUpperCase()] || radio || '未知网络');
  const local = ipAddress(d.ipv4?.address || legacy.primaryAddress) || '未知';
  const gateway = ipAddress(d.ipv4?.gateway || legacy.primaryRouter) || (radio ? '蜂窝内网' : '未知');
  return { label, local, gateway, wifi: !!wifi, identity: JSON.stringify([
    wifi, clean(d.wifi?.bssid), radio, clean(d.cellular?.carrier), local, gateway,
    clean(d.ipv4?.interface), clean(d.ipv6?.address), clean(d.ipv6?.interface),
  ]) };
}
async function readCache(ctx, scope) {
  try {
    const raw = await ctx.storage?.get(CACHE_KEY), cache = typeof raw === 'string' ? JSON.parse(raw) : null;
    return cache?.scope === scope ? cache : { scope };
  } catch { return { scope }; }
}
async function saveCache(ctx, cache) {
  try { await ctx.storage?.set(CACHE_KEY, JSON.stringify(cache)); } catch { /* Cache is optional. */ }
}
function fresh(record, ttl, now) { return ttl > 0 && record?.at > 0 && now >= record.at && now - record.at < ttl * 1000; }
async function request(ctx, url, policy, timeout = 4000) {
  try {
    const r = await ctx.http.get(url, { policy, timeout, redirect: 'manual', credentials: 'omit', headers: { 'User-Agent': UA, Accept: '*/*', 'Accept-Language': 'en-US,en;q=0.9' } });
    const body = typeof r.text === 'function' ? await r.text() : typeof r.body === 'string' ? r.body : '';
    return { status: Number(r.status), body, location: clean(r.headers?.get?.('location') || r.headers?.location || r.headers?.Location, 1000) };
  } catch { return null; }
}
async function jsonRequest(ctx, url, policy) {
  const r = await request(ctx, url, policy);
  if (!r || r.status !== 200) return null;
  try { return JSON.parse(r.body); } catch { return null; }
}
async function latency(ctx, url, policy) {
  const timeout = 2000, start = Date.now(), r = await request(ctx, url, policy, timeout);
  const elapsed = Date.now() - start;
  if (!r && elapsed >= timeout) return '超时';
  if (!r || !Number.isInteger(r.status) || r.status < 100) return '请求失败';
  return r.status >= 200 && r.status < 400 ? `${elapsed} ms` : `HTTP ${r.status}`;
}
async function localInfo(ctx) {
  const [j, delay] = await Promise.all([jsonRequest(ctx, 'https://myip.ipip.net/json', 'DIRECT'), latency(ctx, 'https://www.baidu.com', 'DIRECT')]);
  const loc = Array.isArray(j?.data?.location) ? j.data.location : [];
  return { ip: ipAddress(j?.data?.ip), location: [clean(loc[1]), clean(loc[2])].filter(Boolean).join(' · '), organization: carrier(loc[loc.length - 1]), delay };
}
async function proxyInfo(ctx, policy) {
  // IPPure's IPv4 mirror is also used by clash-ip-checker. Validate the response
  // family even if its DNS changes; never accept IPv6 quality data in this view.
  const [first, delay] = await Promise.all([jsonRequest(ctx, 'https://my.123169.xyz/v1/info', policy), latency(ctx, 'https://cp.cloudflare.com/generate_204', policy)]);
  const j = ipv4Address(first?.ip) ? first : await jsonRequest(ctx, 'https://my.ippure.com/v1/info', policy);
  const ip = ipv4Address(j?.ip);
  if (ip) {
    // These fields describe this exact response's IP. Never mix another self-IP lookup.
    const score = typeof j.fraudScore === 'number' && Number.isFinite(j.fraudScore) && j.fraudScore >= 0 && j.fraudScore <= 100 ? j.fraudScore : null;
    return { ip, ...exitLocation(j), asn: asn(j.asn), organization: clean(j.asOrganization),
      residential: typeof j.isResidential === 'boolean' ? j.isResidential : null, score, source: 'IPPure', delay };
  }
  // Legacy free endpoint is only a fallback. It cannot supply an IPPure score.
  const fallback = await jsonRequest(ctx, 'http://ip-api.com/json/?lang=zh-CN', policy);
  const fallbackIP = fallback?.status === 'success' ? ipv4Address(fallback.query) : '';
  if (!fallbackIP) return { ip: '', cc: '', location: '', asn: '', organization: '', residential: null, score: null, source: '', delay };
  return { ip: fallbackIP, ...exitLocation(fallback), asn: asn(String(fallback?.as || '').split(' ')[0]),
    organization: clean(fallback?.org || fallback?.isp), residential: null, score: null, source: 'ip-api', delay };
}
const unknown = (reason = 'unrecognized') => ({ state: 'unknown', cc: '', reason });
function challengePage(body) {
  const title = body.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1] || '';
  const visible = body.length < 1000 ? body.replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '').replace(/<[^>]+>/g, ' ').trim() : '';
  // Normal Netflix/Disney/TikTok pages include CAPTCHA libraries/translations.
  // A bare substring is not evidence that the response is a challenge page.
  return /just a moment|attention required|access denied|verify.*human|security check|captcha/i.test(title) ||
    /<form[^>]+id=["']challenge-form["']|window\._cf_chl_opt\s*=/i.test(body) ||
    /just a moment|checking your browser|^captcha$|access denied/i.test(visible);
}
function serviceURL(location, base, domains) {
  const origin = base.match(/^https:\/\/[^/]+/i)?.[0];
  if (!origin || !location || /[\s\\]/.test(location)) return '';
  const target = location.startsWith('//') ? `https:${location}` : location.startsWith('/') ? origin + location
    : /^https:\/\//i.test(location) ? location : /^[a-z][a-z\d+.-]*:/i.test(location) ? ''
    : location.startsWith('?') ? base.split('?')[0] + location : base.replace(/[^/]*$/, '') + location;
  const host = target.match(/^https:\/\/([a-z\d.-]+)(?=\/|\?|#|$)/i)?.[1]?.toLowerCase();
  return host && domains.some(d => host === d || host.endsWith('.' + d)) ? target.split('#')[0] : '';
}
async function serviceRequest(ctx, url, policy, domains) {
  const deadline = Date.now() + 7000, seen = new Set();
  for (let hop = 0; hop < 4; hop++) {
    if (seen.has(url)) return { reason: 'redirect', status: 0, body: '' };
    seen.add(url);
    const remaining = deadline - Date.now();
    if (remaining <= 0) return { reason: 'timeout', status: 0, body: '' };
    const r = await request(ctx, url, policy, Math.min(remaining, 4000));
    if (!r) return { reason: 'connection', status: 0, body: '' };
    r.url = url;
    if (![301, 302, 303, 307, 308].includes(r.status)) return r;
    if (/\/(?:unavailable|unsupported-country)(?:[/?#]|$)/i.test(r.location)) return r;
    const next = serviceURL(r.location, url, domains);
    if (!next) return { ...r, reason: 'redirect' };
    url = next;
  }
  return { reason: 'redirect', status: 0, body: '' };
}
function serviceResult(r, id) {
  if (!r) return unknown('connection');
  if (r.reason) return unknown(r.reason);
  const body = (r.body || '').replace(/\\"/g, '"'), location = r.location || '';
  if (r.status === 429) return unknown('rate_limit');
  if (r.status >= 500) return unknown(`http_${r.status}`);
  if (challengePage(body)) return unknown('challenge');
  const title = body.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1] || '';
  if (/\/(?:unavailable|unsupported-country)(?:[/?#]|$)|unsupported.country/i.test(location) ||
    /app unavailable|not available in your (country|region)/i.test(title) ||
    body.length < 2000 && /app unavailable|not available in your (country|region)|not available in certain regions|forbidden-location/i.test(body)) return { state: 'restricted', cc: '' };
  if (r.status !== 200) return unknown(`http_${r.status}`);
  if (!body.trim()) return unknown('empty');
  if (id === 'GPT' || id === 'CL') {
    const cc = country(body.match(/^loc=([A-Z]{2,3})\s*$/im)?.[1]);
    // Cloudflare trace is regional evidence, not a product unlock test.
    return cc ? { state: 'region', cc } : unknown();
  }
  if (id === 'TK') {
    const cc = country(body.match(/"region"\s*:\s*"([A-Z]{2})(?:-[A-Z\d]+)?"/i)?.[1]);
    return cc ? { state: 'reachable', cc } : unknown();
  }
  if (id === 'DP') {
    const supported = body.match(/"inSupportedLocation"\s*:\s*(true|false)/i)?.[1];
    const cc = country(body.match(/"(?:countryCode|region)"\s*:\s*"([A-Z]{2})"/i)?.[1]);
    if (supported === 'false') return { state: 'restricted', cc };
    if (supported === 'true' || /Disney\+/i.test(title) && cc) return { state: 'reachable', cc };
  }
  if (id === 'GM') {
    const raw = body.match(/,\s*2,\s*1,\s*200,\s*"([A-Z]{2,3})"/i)?.[1];
    if (raw) {
      const cc = country(raw);
      return cc ? { state: 'region', cc } : unknown();
    }
    if (/BardChatUi|boq_assistant-bard/i.test(body)) return { state: 'reachable', cc: '' };
  }
  if (id === 'NF') {
    const titleID = r.url?.match(/\/title\/(\d+)/)?.[1];
    if (/Netflix/i.test(title) && titleID && body.includes(titleID)) {
      const cc = country(r.url.match(/netflix\.com\/([a-z]{2})(?:-[a-z]{2})?\/title\//i)?.[1]);
      return { state: 'reachable', cc };
    }
  }
  return unknown();
}
async function services(ctx, policy, ids) {
  const endpoints = [['DP', 'https://www.disneyplus.com/', 'disneyplus.com'], ['TK', 'https://www.tiktok.com/', 'tiktok.com'], ['GPT', 'https://chatgpt.com/cdn-cgi/trace', 'chatgpt.com'], ['CL', 'https://claude.ai/cdn-cgi/trace', 'claude.ai'], ['GM', 'https://gemini.google.com/', 'gemini.google.com']];
  const jobs = endpoints.filter(([id]) => ids.includes(id)).map(async ([id, url, domain]) => {
    const r = await serviceRequest(ctx, url, policy, [domain]);
    return [id, serviceResult(r, id)];
  });
  if (ids.includes('NF')) jobs.push((async () => {
    const responses = await Promise.all(['70143836', '81280792'].map(id => serviceRequest(ctx, `https://www.netflix.com/title/${id}`, policy, ['netflix.com'])));
    const [a, b] = responses.map(r => serviceResult(r, 'NF'));
    if (a.state === 'reachable' && b.state === 'reachable') return ['NF', a];
    if ((responses[0]?.status === 404 && b.state === 'reachable') || (responses[1]?.status === 404 && a.state === 'reachable')) return ['NF', { state: 'limited', cc: a.cc || b.cc }];
    if (a.state === 'restricted' || b.state === 'restricted') return ['NF', a.state === 'restricted' ? a : b];
    return ['NF', a.state === 'unknown' ? a : b];
  })());
  return Object.fromEntries(await Promise.all(jobs));
}
export async function collectRadar(ctx) {
  const env = ctx.env || {}, net = network(ctx), now = Date.now();
  const policy = clean(env.RADAR_POLICY, 80) || 'Proxy';
  const force = ctx.script?.name === '网络诊断雷达 · 立即检测';
  const localTTL = numberOption(env.RADAR_LOCAL_CACHE_SECONDS, 60, 0, 600);
  const serviceTTL = numberOption(env.RADAR_SERVICE_CACHE_SECONDS, 600, 0, 3600);
  const scope = JSON.stringify([net.identity, policy]), cache = await readCache(ctx, scope);
  const [local, proxy] = await Promise.all([
    !force && fresh(cache.local, localTTL, now) && cache.local.data?.ip ? cache.local.data : localInfo(ctx),
    proxyInfo(ctx, policy), // Recheck egress even if a group's name is unchanged.
  ]);
  if (local.ip && local !== cache.local?.data) cache.local = { at: now, data: local };
  let checks = Object.fromEntries(SERVICE_IDS.map(id => [id, unknown('no_exit')])), checkedAt = now, cached = false;
  const enabled = String(env.RADAR_SERVICES_ENABLED || 'true') !== 'false';
  if (enabled && proxy.ip) {
    const previous = cache.services?.ip === proxy.ip ? cache.services.data || {} : {};
    const pending = SERVICE_IDS.filter(id => force || !['reachable', 'restricted', 'limited', 'region', 'unknown'].includes(previous[id]?.state) ||
      !fresh(previous[id], previous[id]?.state === 'unknown' ? Math.min(30, serviceTTL) : serviceTTL, now));
    const results = await services(ctx, policy, pending);
    checks = Object.fromEntries(SERVICE_IDS.map(id => [id, pending.includes(id) ? { ...results[id], at: now } : previous[id]]));
    checkedAt = Math.min(...SERVICE_IDS.map(id => checks[id].at));
    cached = pending.length < SERVICE_IDS.length;
    cache.services = { ip: proxy.ip, data: checks };
  } else delete cache.services;
  await saveCache(ctx, cache);
  return { net, local, proxy, policy, checks, checkedAt, cached, enabled, at: now };
}
function displayIP(ip, large, masked) {
  if (!ip) return '未知';
  if (masked && ipAddress(ip)) return ip.includes(':') ? ip.split(':').slice(0, 2).join(':') + ':*' : ip.split('.').slice(0, 2).join('.') + '.*.*';
  if (!large && ip.includes(':') && ip.length > 19) return ip.slice(0, 9) + '…' + ip.slice(-5);
  return ip;
}
function clock(at) { const d = new Date(at); return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`; }

function serviceStatus(result = unknown()) {
  switch (result.state) {
    case 'region': {
      // Previous Gemini results may remain in the service cache until the next probe.
      const cc = country(result.cc);
      return cc ? [cc, C.region] : ['未知', C.dim];
    }
    case 'reachable': return [result.cc ? result.cc + ' ✓' : '✓', C.green];
    case 'restricted': return ['受限', C.red];
    case 'limited': return ['部分', C.amber];
    default: {
      const reasons = { no_exit: '未测', challenge: '验证', timeout: '超时', connection: '连接', redirect: '跳转', rate_limit: '限流', empty: '空响应', unrecognized: '解析' };
      return [reasons[result.reason] || (/^http_\d{3}$/.test(result.reason) ? result.reason.slice(5) : '未知'), C.dim];
    }
  }
}

function text(value, size, color = C.ink, weight = 'medium') {
  return { type: 'text', text: value && value !== '未知' ? value : '—', font: { size, weight }, textColor: color, maxLines: 1, minScale: 1 };
}
function fit(value, size, color, weight, textAlign = 'left') {
  return { ...text(value, size, color, weight), flex: 1, textAlign };
}
function row(children, gap, box = {}) {
  return { type: 'stack', direction: 'row', alignItems: 'center', children, gap, ...box };
}
function column(children, gap, box = {}) {
  return { type: 'stack', direction: 'column', alignItems: 'start', children, gap, ...box };
}
function symbol(name, color, size) {
  return { type: 'image', src: 'sf-symbol:' + name, color, width: size, height: size };
}
function radarIcon(size) {
  const src = "data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'>" +
    "<circle cx='16' cy='16' r='16' fill='#007F76'/><circle cx='16' cy='16' r='11.5' fill='none' stroke='#8BEADD' stroke-width='1.4'/>" +
    "<circle cx='16' cy='16' r='6' fill='none' stroke='#8BEADD' stroke-width='1.4'/><path d='M16 16V5A11 11 0 0 1 25 9Z' fill='#54D9BD'/>" +
    "<path d='M16 16L25 9' stroke='white' stroke-width='2' stroke-linecap='round'/><circle cx='11' cy='20' r='2.3' fill='white'/></svg>";
  return { type: 'image', src, width: size, height: size };
}
function quality(proxy, large, small) {
  const { residential, score } = proxy;
  const property = residential === true ? '住宅网络' : residential === false ? '机房 / 商业' : '属性未知';
  const icon = residential === true ? 'house.fill' : residential === false ? 'building.2.fill' : 'questionmark.circle';
  const rated = Number.isFinite(score);
  const [level, color] = !rated ? ['无评分', C.dim] : score >= 70 ? ['高风险', C.red]
    : score >= 40 ? ['中风险', C.amber] : ['低风险', C.green];
  const size = large ? 12 : 10.5;
  const items = small ? [] : [symbol(icon, C.dim, size), fit(property, size)];
  items.push(text('IPPure', size, C.dim), text(rated ? score + ' · ' + level : level, size, color, 'semibold'));
  if (rated && !small) {
    // Keep zero and a missing score distinct. Never pass zero flex to a segment.
    const part = (flex, backgroundColor) => row([], 0, { flex, height: 5, backgroundColor });
    items.push(row([...(score > 0 ? [part(score, color)] : []), ...(score < 100 ? [part(100 - score, C.track)] : [])],
      0, { width: large ? 56 : 40, height: 5, borderRadius: 2.5 }));
  }
  return row(items, large ? 7 : 4, { height: large ? 28 : 18, padding: [0, large ? 9 : 6, 0, large ? 9 : 6], backgroundColor: C.surface, borderRadius: large ? 8 : 5 });
}
function servicePanel(model, large, small) {
  if (!model.enabled || !model.proxy.ip) {
    const message = model.enabled ? '缺少 IPv4，服务未检测' : '服务检测已关闭';
    return row([symbol('pause.circle', C.dim, 13), fit(message, small ? 10 : 12, C.dim)], 5, { height: large ? 28 : 20 });
  }
  const cell = id => {
    const [status, color] = serviceStatus(model.checks[id]);
    const name = SERVICE_NAMES[id];
    if (large) return row([fit(name, 11.5), text(status, 11, color, 'semibold')], 3,
      { height: 23, flex: 1, padding: [0, 6, 0, 6], backgroundColor: C.surface, borderRadius: 6 });
    if (small) return row([fit(id + ' ' + (status === '空响应' ? '空' : status), 10, color, 'semibold', 'center')], 0, { height: 14, flex: 1 });
    return column([text(name, 10, C.dim), text(status, 10.5, color, 'semibold')], 1, { height: 26, flex: 1, alignItems: 'center' });
  };
  if (!small && !large) return row(SERVICE_IDS.map(cell), 1, { height: 26 });
  const lines = [0, 3].map(start => row(SERVICE_IDS.slice(start, start + 3).map(cell), large ? 5 : 1, { height: large ? 23 : 14 }));
  if (small) return column(lines, 2, { height: 30 });
  const stamp = (model.cached ? '含缓存 · 最早 ' : '检测于 ') + clock(model.checkedAt);
  return column([
    row([fit('服务探测', 13, C.ink, 'semibold'), text(stamp, 11, C.dim)], 6, { height: 17 }),
    ...lines,
    row([fit('✓ 页面可达   ·   地区码来自服务响应', 10.5, C.dim)], 0, { height: 14 }),
  ], 4, { height: 89 });
}

function routes(model, large, small, masked) {
  const { net, local, proxy, policy } = model;
  const ip = value => displayIP(value, large, masked);
  const heading = (icon, title, color, delay) => row([
    symbol(icon, color, large ? 15 : 12), fit(title, large ? 13 : 11, color, 'semibold'),
    text(delay, large ? 12 : 10.5, / ms$/.test(delay) ? color : C.amber, 'semibold'),
  ], 4, { height: large ? 17 : 14, flex: 1 });
  const address = value => row([fit(value, large ? 17 : 14, C.ink, 'bold')], 0, { height: large ? 22 : 17, ...(!small && { flex: 1 }) });
  const detail = (label, value) => row([text(label, large ? 11.5 : 10, C.dim), fit(value, large ? 12 : 10.5, C.ink, 'medium', 'right')], 5,
    { height: large ? 16 : 13, flex: 1 });
  const location = (value, suffix) => row([fit(value, large ? 12 : 10.5, C.dim),
    ...(!large ? [fit(suffix, 10.5, C.dim, 'medium', 'right')] : [])], 3, { height: large ? 16 : 13, flex: 1 });
  const exit = proxy.ip ? ip(proxy.ip) : 'IPv4 未知';
  const proxyHeading = heading('paperplane.fill', '代理出口', C.proxy, proxy.delay);
  if (small) {
    // A single route keeps the exit address legible on a square widget.
    return column([proxyHeading, address(exit), detail('落地', proxy.location), detail('策略', policy)], 1, { flex: 1 });
  }

  // Share the remaining height row by row so both sides keep the same baselines.
  const pair = (left, right, box = { flex: 1 }) => row([left, right], large ? 20 : 16, box);
  return column([
    pair(heading(net.wifi ? 'wifi' : 'antenna.radiowaves.left.and.right', '本地直连', C.local, local.delay), proxyHeading),
    pair(address(local.ip ? ip(local.ip) : '公网未知'), address(exit), { height: large ? 22 : 18 }),
    pair(location(local.location, local.organization), location(proxy.location, proxy.asn)),
    pair(detail('网络', net.label), detail('组织', proxy.organization)),
    pair(detail('内网', ip(net.local)), detail('策略', policy)),
    ...(large ? [
      pair(detail('运营商', local.organization), detail('ASN', proxy.asn)),
      pair(detail('网关', ip(net.gateway)), detail('来源', proxy.source)),
    ] : []),
  ], large ? 2 : 0, { flex: 1 });
}

export function renderRadar(model, ctx) {
  const env = ctx.env || {}, hint = String(env.RADAR_LAYOUT || 'auto').toLowerCase();
  const family = ctx.widgetFamily || ctx.family || ctx.widget?.family || '';
  const auto = !['small', 'medium', 'large'].includes(hint);
  const large = hint === 'large' || (auto && /large|extra/i.test(family));
  const small = hint === 'small' || (auto && /small/i.test(family));
  const masked = String(env.RADAR_MASK_IP) === 'true';
  const title = small ? '网络雷达' : '网络诊断雷达';
  const time = clock(model.at);
  let stamp = time;
  if (!large && model.cached) {
    stamp = '缓存 ' + clock(model.checkedAt);
    if (!small) stamp += '   更新 ' + time;
  }
  const header = row([radarIcon(large ? 24 : 17), fit(title, large ? 18 : small ? 12 : 14, C.ink, 'bold'),
    text(stamp, large ? 12 : 10, C.dim)], large ? 7 : 5, { height: large ? 25 : 18 });
  const x = large ? 14 : small ? 10 : 11, y = large ? 11 : small ? 7 : 5;
  return {
    type: 'widget', backgroundColor: C.bg, padding: [y, x, y, x], gap: large ? 7 : small ? 3 : 2,
    refreshAfter: new Date(model.at + 60_000).toISOString(),
    children: [header, routes(model, large, small, masked), quality(model.proxy, large, small), servicePanel(model, large, small)],
  };
}
export default async function(ctx) { return renderRadar(await collectRadar(ctx), ctx); }

import test from 'node:test';
import assert from 'node:assert/strict';
import { radar, fixture, texts, walk, serviceCalls } from './fixtures.mjs';

const directProbe = 'https://wifi.vivo.com.cn/generate_204';
const proxyProbe = 'https://cp.cloudflare.com/generate_204';

function setup(t, opts) {
  const f = fixture(opts);
  t.mock.method(Date, 'now', () => f.state.now);
  return f;
}
function serviceCells(tree) {
  return walk(tree.children[3]).filter(n => n.flex === 1 && n.children?.length === 2);
}
test('independent self-IP requests use the selected policy, without sending the first IP to the second', async t => {
  const f = setup(t), result = await radar.collectRadar(f.ctx);
  assert.equal(result.proxy.ip, f.state.ip);
  assert.equal(result.proxy.asn, 'AS64496');
  assert.equal(result.proxy.score, 18);
  assert.equal(result.proxy.organization, 'Example Network');
  assert.equal(result.proxy.location, '日本 · 东京');
  const geo = f.calls.filter(c => c.url.includes('ipwho.is'));
  assert.equal(geo.length, 1);
  assert.equal(geo[0].url, 'https://ipwho.is/?lang=zh-CN&fields=success,ip,country,city,connection.asn,connection.org,connection.isp');
  assert.ok(geo[0].timeout > 0 && geo[0].timeout <= 4000);
  assert.equal(f.calls.length, 12);
  for (const call of f.calls) {
    assert.ok(call.url.startsWith('https://'));
    assert.equal(call.policy, call.url === 'https://myip.ipip.net/json' || call.url === directProbe ? 'DIRECT' : 'Proxy');
    assert.equal(call.redirect, 'manual');
    assert.equal(call.credentials, 'omit');
    assert.equal('followRedirect' in call, false);
  }
  assert.equal(result.checks.GPT.cc, 'JP');
  assert.equal(result.checks.DP.cc, 'JP'); // Parsed from the Disney page, not the proxy IP.
});
test('compact US exit and matching AI region codes render in every size', async t => {
  const f = setup(t);
  f.state.replies.set('ippure.com', { body: {
    ip: f.state.ip, countryCode: 'US', country: 'United States', city: 'Los Angeles', asn: 64496,
  } });
  f.state.replies.set('ipwho.is', { body: { success: true, ip: f.state.ip, country: '美国', city: '洛杉矶' } });
  f.state.replies.set('cdn-cgi/trace', { body: 'loc=US\n' });
  f.state.replies.set('gemini', { body: '[0,2,1,200,"USA"]' });
  const model = await radar.collectRadar(f.ctx);
  assert.equal(model.proxy.location, '美国 · 洛杉矶');
  assert.equal(f.calls.length, 12);
  for (const layout of ['small', 'medium', 'large']) {
    const tree = radar.renderRadar(model, { env: { RADAR_LAYOUT: layout } });
    assert.ok(texts(tree).includes('美国 · 洛杉矶'));
    assert.doesNotMatch(JSON.stringify(tree), /United States|Los Angeles|USA/);
    if (layout === 'small') assert.deepEqual(texts(tree.children[3]).slice(3), ['GPT US', 'CL US', 'GM US']);
    else assert.deepEqual(serviceCells(tree).slice(3).map(texts), [['ChatGPT', 'US'], ['Claude', 'US'], ['Gemini', 'US']]);
  }
});
test('same IPv4 accepts only localized country and city, never ipwho.is network or quality fields', async t => {
  const f = setup(t);
  f.state.replies.set('ippure.com', { body: {
    ip: f.state.ip, countryCode: 'US', country: 'United States', city: 'San Diego',
    asn: 64496, asOrganization: 'Original', fraudScore: 0, isResidential: false,
  } });
  f.state.replies.set('ipwho.is', { body: {
    success: true, ip: f.state.ip, country: '美国', city: '圣迭戈', connection: { asn: 64497, org: 'Other' },
    fraudScore: 99, isResidential: true,
  } });
  const { proxy } = await radar.collectRadar(f.ctx);
  assert.deepEqual(proxy, {
    ip: f.state.ip, cc: 'US', location: '美国 · 圣迭戈', asn: 'AS64496', organization: 'Original',
    residential: false, score: 0, source: 'IPPure', delay: '0 ms',
  });
  f.state.ip = '203.0.113.43';
  f.state.replies.set('ippure.com', { body: { ip: f.state.ip, countryCode: 'JP', country: 'Japan', city: 'Tokyo' } });
  assert.equal((await radar.collectRadar(f.ctx)).proxy.location, '日本 · Tokyo');
});
test('ignore mismatched, missing, failed or non-IPv4 locations even with warm service results', async t => {
  const f = setup(t), geo = { success: true, ip: f.state.ip, country: '别处', city: '外地' };
  const original = (await radar.collectRadar(f.ctx)).proxy;
  for (const reply of [
    { body: { ...geo, ip: '203.0.113.43' } }, { body: { ...geo, ip: '2001:db8::1' } },
    { body: { ...geo, ip: undefined } }, { body: { ...geo, ip: '999.2.3.4' } },
    { body: { ...geo, success: false } }, { body: '{bad' }, { status: 429, body: geo }, new Error('timeout'),
  ]) {
    f.state.replies.set('ipwho.is', reply);
    const result = await radar.collectRadar(f.ctx);
    assert.deepEqual(result.proxy, original);
    assert.equal(result.cached, true);
  }
});
test('Chinese names are optional per field and a city state is displayed once', async t => {
  const f = setup(t);
  f.ctx.script.name = '网络诊断雷达 · 立即检测';
  for (const [cc, name, city, translated, expected] of [
    ['SG', 'Singapore', 'Singapore', { country: '新加坡', city: '新加坡' }, '新加坡'],
    ['US', 'United States', 'San Diego', { country: '美国' }, '美国 · San Diego'],
    ['AT', 'Austria', 'Vienna', { city: '维也纳' }, '奥地利 · 维也纳'],
    ['CA', 'Canada', 'London', { country: 'Canada', city: 'Other' }, '加拿大 · London'],
  ]) {
    f.state.replies.set('ippure.com', { body: { ip: f.state.ip, countryCode: cc, country: name, city } });
    f.state.replies.set('ipwho.is', { body: { success: true, ip: f.state.ip, ...translated } });
    assert.equal((await radar.collectRadar(f.ctx)).proxy.location, expected);
  }
});
test('a location redirect to HTTP is never followed, even when IPPure is unavailable', async t => {
  const f = setup(t, { pureFails: true });
  f.state.replies.set('ipwho.is', { status: 302, location: 'http://ipwho.is/' });
  const result = await radar.collectRadar(f.ctx);
  assert.equal(result.proxy.ip, '');
  assert.equal(result.proxy.location, '');
  assert.equal(serviceCalls(f.calls).length, 0);
  assert.equal(f.calls.filter(c => c.url.includes('ipwho.is')).length, 1);
  assert.ok(f.calls.every(c => c.url.startsWith('https://') && c.redirect === 'manual'));
});
test('cached Chinese labels require a fresh matching IPv4, expire and respect force refresh', async t => {
  const f = setup(t);
  const reply = city => f.state.replies.set('ipwho.is', { body: { success: true, ip: f.state.ip, country: '日本', city } });
  const geoCalls = () => f.calls.filter(c => c.url.includes('ipwho.is')).length;
  reply('东京');
  await radar.collectRadar(f.ctx);
  f.calls.length = 0;
  reply('大阪');
  f.state.now += 299_000;
  f.state.score = 91;
  const warm = await radar.collectRadar(f.ctx);
  assert.equal(warm.proxy.score, 91);
  assert.equal(warm.proxy.location, '日本 · 东京');
  assert.equal(geoCalls(), 0);
  f.state.now += 1000;
  assert.equal((await radar.collectRadar(f.ctx)).proxy.location, '日本 · 大阪');
  assert.equal(geoCalls(), 1);
  f.ctx.script.name = '网络诊断雷达 · 立即检测';
  reply('名古屋');
  assert.equal((await radar.collectRadar(f.ctx)).proxy.location, '日本 · 名古屋');
  assert.equal(geoCalls(), 2);
  f.ctx.script.name = '网络诊断雷达';
  f.state.ip = '203.0.113.45';
  reply('横滨');
  assert.equal((await radar.collectRadar(f.ctx)).proxy.location, '日本 · 横滨');
  assert.equal(geoCalls(), 3);
  f.state.pureFails = true;
  assert.equal((await radar.collectRadar(f.ctx)).proxy.location, '');
  assert.equal(geoCalls(), 4);
});
test('without Intl.DisplayNames a mismatched lookup falls back to IPPure code and city', async t => {
  const f = setup(t);
  t.mock.method(Intl, 'DisplayNames', function () { throw new Error('unavailable'); });
  f.state.replies.set('ippure.com', { body: { ip: f.state.ip, countryCode: 'US', country: 'United States', city: 'Seattle' } });
  assert.equal((await radar.collectRadar(f.ctx)).proxy.location, 'US · Seattle');
});
test('AI regions follow each service, including previous three-letter cache entries', async t => {
  const f = setup(t);
  f.state.replies.set('chatgpt', { body: 'loc=US\n' });
  f.state.replies.set('claude', { body: 'loc=GB\n' });
  f.state.replies.set('gemini', { body: '[0,2,1,200,"AUT"]' });
  const model = await radar.collectRadar(f.ctx);
  assert.deepEqual(serviceCells(radar.renderRadar(model, f.ctx)).slice(3).map(texts),
    [['ChatGPT', 'US'], ['Claude', 'GB'], ['Gemini', 'AT']]);
  const [key, raw] = [...f.store][0], cache = JSON.parse(raw);
  cache.services.data.GM.cc = 'USA';
  f.store.set(key, JSON.stringify(cache));
  f.calls.length = 0;
  assert.deepEqual(texts(serviceCells(await radar.default(f.ctx))[5]), ['Gemini', 'US']);
  assert.equal(serviceCalls(f.calls).length, 0);
  f.ctx.script.name = '网络诊断雷达 · 立即检测';
  f.state.replies.set('gemini', { body: '[0,2,1,200,"SG"]' });
  assert.equal((await radar.collectRadar(f.ctx)).checks.GM.cc, 'SG');
  f.state.replies.set('gemini', { body: '[0,2,1,200,"ZZZ"]' });
  assert.equal((await radar.collectRadar(f.ctx)).checks.GM.state, 'unknown');
});
test('GPT timeout is unknown even when exit lookup succeeds', async t => {
  const f = setup(t); f.state.replies.set('chatgpt', new Error('timeout'));
  const result = await radar.collectRadar(f.ctx);
  assert.equal(result.checks.GPT.state, 'unknown');
  const tree = radar.renderRadar(result, f.ctx);
  assert.deepEqual(texts(serviceCells(tree)[3]), ['ChatGPT', '连接']);
});
test('all requests failing returns valid widget without any successful check', async t => {
  const f = setup(t, { allFail: true });
  const tree = await radar.default(f.ctx);
  assert.equal(tree.type, 'widget');
  assert.equal(texts(tree).some(s => s.includes('✓')), false);
  assert.equal(serviceCalls(f.calls).length, 0);
  for (const value of ['IPv4 未知', 'IPPure', '无评分', '缺少 IPv4，服务未检测']) assert.ok(texts(tree).includes(value));
  assert.equal(texts(tree).filter(v => v === '请求失败').length, 2);
  assert.equal(texts(tree).includes('超时'), false);
});
test('direct probe requires 204 and never follows a portal redirect or affects proxy timing', async t => {
  const f = setup(t);
  f.ctx.env.RADAR_POLICY = 'MyProxy';
  f.ctx.script.name = '网络诊断雷达 · 立即检测';
  for (const status of [204, 200, 302, 400]) {
    f.calls.length = 0;
    f.state.replies.set('=' + directProbe, { status, body: status === 200 ? 'Sign in' : '',
      location: status === 302 ? 'https://portal.invalid/login' : '' });
    const model = await radar.collectRadar(f.ctx);
    assert.equal(model.local.delay, status === 204 ? '0 ms' : 'HTTP ' + status);
    assert.equal(model.proxy.delay, '0 ms');
    assert.deepEqual(f.calls.filter(c => c.timeout === 2000).map(c => [c.url, c.policy, c.redirect]), [
      [directProbe, 'DIRECT', 'manual'], [proxyProbe, 'MyProxy', 'manual'],
    ]);
    assert.ok(!f.calls.some(c => c.url.includes('portal.invalid')));
  }
});
test('a cached error from the former direct probe is discarded without flushing service results', async t => {
  const f = setup(t);
  await radar.collectRadar(f.ctx);
  const [key, raw] = [...f.store][0], cache = JSON.parse(raw);
  delete cache.local.probe;
  cache.local.data.delay = 'HTTP 400';
  f.store.set(key, JSON.stringify(cache));
  f.calls.length = 0;
  const refreshed = await radar.collectRadar(f.ctx);
  assert.equal(refreshed.local.delay, '0 ms');
  assert.equal(f.calls.filter(c => c.url === directProbe).length, 1);
  assert.equal(serviceCalls(f.calls).length, 0);
  assert.equal(JSON.parse(f.store.get(key)).local.probe, directProbe);
});
test('HTTP errors, transport failures and successful timings remain distinct', async t => {
  const f = setup(t);
  f.state.replies.set('=' + directProbe, { status: 503 });
  f.state.replies.set('=' + proxyProbe, new Error('offline'));
  const model = await radar.collectRadar(f.ctx);
  assert.equal(model.local.delay, 'HTTP 503');
  assert.equal(model.proxy.delay, '请求失败');
  for (const layout of ['medium', 'large']) {
    const headers = radar.renderRadar(model, { env: { RADAR_LAYOUT: layout } }).children[1].children[0];
    assert.deepEqual(texts(headers), ['本地直连', 'HTTP 503', '代理出口', '请求失败']);
  }
});
test('a request failing after its time budget shows a timeout', async t => {
  const f = setup(t), get = f.ctx.http.get;
  f.ctx.http.get = async (url, options) => {
    if (url === proxyProbe) {
      f.state.now += options.timeout;
      throw new Error('deadline');
    }
    return get(url, options);
  };
  assert.equal((await radar.collectRadar(f.ctx)).proxy.delay, '超时');
});
test('challenge pages, empty success, redirects and 500 errors cannot become reachable', async t => {
  const f = setup(t);
  f.state.replies.set('claude', { status: 403, body: '<html>Just a moment cf-turnstile</html>' });
  f.state.replies.set('disney', { status: 200, body: '' });
  f.state.replies.set('gemini', { status: 302, location: '/login' });
  f.state.replies.set('chatgpt', { status: 500, body: 'loc=JP\nApp unavailable' });
  const r = await radar.collectRadar(f.ctx);
  for (const id of ['CL', 'DP', 'GM', 'GPT']) assert.equal(r.checks[id].state, 'unknown', id);
});
test('explicit restriction and partial Netflix reachability are distinct', async t => {
  const f = setup(t);
  f.state.replies.set('70143836', { status: 404, body: '<html><title>Not found</title></html>' });
  f.state.replies.set('disney', { status: 302, location: 'https://www.disneyplus.com/unavailable' });
  f.state.replies.set('gemini', { status: 302, location: 'https://gemini.google.com/faq/' });
  const r = await radar.collectRadar(f.ctx);
  assert.equal(r.checks.NF.state, 'limited');
  assert.equal(r.checks.DP.state, 'restricted');
  assert.equal(r.checks.GM.state, 'unknown'); // A generic FAQ redirect is not a geo denial.
});
test('fallback has its own exit IP and never inherits the previous IPPure score', async t => {
  const f = setup(t);
  await radar.collectRadar(f.ctx);
  f.state.pureFails = true; f.calls.length = 0;
  const r = await radar.collectRadar(f.ctx);
  assert.equal(r.proxy.ip, '198.51.100.88');
  assert.equal(r.proxy.asn, 'AS64497');
  assert.equal(r.proxy.organization, 'Fallback Network');
  assert.equal(r.proxy.source, 'ipwho.is');
  assert.ok(f.calls.every(c => c.url.startsWith('https://')));
  assert.equal(r.proxy.location, '');
  assert.equal(r.proxy.cc, '');
  assert.equal(f.calls.filter(c => c.url.includes('ipwho.is')).length, 1);
  assert.equal(r.proxy.score, null);
  assert.equal(r.proxy.residential, null);
  assert.equal(r.cached, false);
  assert.equal(serviceCalls(f.calls).length, 7);
});
test('invalid score types and bounds display no data; zero remains a score', async t => {
  const f = setup(t);
  for (const score of [null, '', '18', false, -1, 101]) {
    f.state.score = score;
    assert.equal((await radar.collectRadar(f.ctx)).proxy.score, null);
  }
  f.state.score = 0;
  assert.equal((await radar.collectRadar(f.ctx)).proxy.score, 0);
});
test('invalid IP and malformed JSON fall back instead of accepting unbound scores', async t => {
  const f = setup(t);
  for (const bad of ['999.1.1.1', 'abcd', '1:2:3', '1::2::3', ':1::2', '1:2:3:4:5:6:7:8:']) {
    f.state.ip = bad;
    assert.equal((await radar.collectRadar(f.ctx)).proxy.source, 'ipwho.is');
  }
  f.state.replies.set('ippure.com', { status: 200, body: '{invalid' });
  assert.equal((await radar.collectRadar(f.ctx)).proxy.score, null);
});
test('normal refresh rechecks actual exit, while warm local and service caches suppress duplicate requests', async t => {
  const f = setup(t);
  await radar.collectRadar(f.ctx); f.calls.length = 0; f.state.now += 1000;
  const r = await radar.collectRadar(f.ctx);
  assert.equal(f.calls.length, 3);
  assert.equal(f.calls.filter(c => c.url.includes('ipwho.is')).length, 1);
  assert.equal(r.cached, true);
  assert.equal(serviceCalls(f.calls).length, 0);
  f.state.ip = '203.0.113.43'; f.calls.length = 0;
  assert.equal((await radar.collectRadar(f.ctx)).cached, false);
  assert.equal(serviceCalls(f.calls).length, 7);
});
test('unknown items retry independently without re-requesting successful services', async t => {
  const f = setup(t); f.state.replies.set('chatgpt', new Error('timeout'));
  await radar.collectRadar(f.ctx); f.calls.length = 0; f.state.now += 31_000;
  f.state.replies.delete('chatgpt');
  const r = await radar.collectRadar(f.ctx);
  assert.equal(serviceCalls(f.calls).length, 1);
  assert.equal(r.checks.GPT.state, 'region');
  assert.equal(r.cached, true);
});
test('network and selected policy changes invalidate caches even at the same exit IP', async t => {
  const f = setup(t);
  await radar.collectRadar(f.ctx); f.calls.length = 0;
  f.ctx.device.wifi.ssid = 'Other Wi-Fi';
  await radar.collectRadar(f.ctx);
  assert.equal(f.calls.length, 12);
  f.ctx.env.RADAR_POLICY = 'MyProxy'; f.calls.length = 0;
  await radar.collectRadar(f.ctx);
  assert.equal(serviceCalls(f.calls).every(c => c.policy === 'MyProxy'), true);
  assert.equal(f.calls.find(c => c.url.includes('ipwho.is')).policy, 'MyProxy');
  assert.equal(f.calls.length, 12);
});
test('manual force bypasses caches, disable makes zero service requests', async t => {
  const f = setup(t);
  await radar.collectRadar(f.ctx); f.calls.length = 0;
  f.ctx.script.name = '网络诊断雷达 · 立即检测';
  await radar.collectRadar(f.ctx);
  assert.equal(f.calls.length, 12);
  f.ctx.env.RADAR_SERVICES_ENABLED = 'false'; f.calls.length = 0;
  const tree = await radar.default(f.ctx);
  assert.equal(serviceCalls(f.calls).length, 0);
  assert.deepEqual(texts(tree.children[3]), ['服务检测已关闭']);
});
test('cache expiry and explicit zero TTL request fresh data', async t => {
  const f = setup(t);
  await radar.collectRadar(f.ctx); f.calls.length = 0; f.state.now += 601_000;
  assert.equal((await radar.collectRadar(f.ctx)).cached, false);
  assert.equal(f.calls.length, 12);
  f.ctx.env.RADAR_LOCAL_CACHE_SECONDS = '0'; f.ctx.env.RADAR_SERVICE_CACHE_SECONDS = '0'; f.calls.length = 0;
  await radar.collectRadar(f.ctx);
  assert.equal(f.calls.length, 12);
});
test('storage failures do not prevent rendering or leak raw errors', async t => {
  const f = setup(t);
  f.ctx.storage = { get: () => { throw new Error('PRIVATE raw failure'); }, set: () => { throw new Error('PRIVATE raw failure'); } };
  const tree = await radar.default(f.ctx);
  assert.equal(tree.type, 'widget');
  assert.equal(JSON.stringify(tree).includes('PRIVATE'), false);
});
test('medium and large align direct and proxy timings, IPs and metadata', async t => {
  const f = setup(t), model = await radar.collectRadar(f.ctx);
  for (const layout of ['medium', 'large']) {
    const tree = radar.renderRadar(model, { env: { RADAR_LAYOUT: layout } });
    const rows = tree.children[1].children;
    assert.equal(rows.length, layout === 'large' ? 7 : 5);
    for (const row of rows) {
      assert.equal(row.children.length, 2);
      assert.equal(row.children[0].height, row.children[1].height);
      assert.ok(row.children.every(cell => cell.flex === 1));
    }
    assert.deepEqual(texts(rows[0]), ['本地直连', '0 ms', '代理出口', '0 ms']);
    assert.deepEqual(texts(rows[1]), [model.local.ip, model.proxy.ip]);
    assert.ok(rows[0].children.every(c => c.children[0].src.startsWith('sf-symbol:')));
    for (const value of ['内网', '组织', '策略', '中国电信', 'AS64496', model.net.label, model.proxy.organization]) {
      assert.ok(texts(tree).includes(value), value);
    }
    for (const label of ['网关', '来源']) assert.equal(texts(tree).includes(label), layout === 'large');
    assert.ok(tree.children[0].children[0].src.startsWith('data:image/svg+xml,'));
  }
});
test('both layouts keep every data value on one line, including organization and unexpected IPv6', async t => {
  const f = setup(t);
  f.ctx.env.RADAR_LAYOUT = 'large';
  const model = await radar.collectRadar(f.ctx);
  model.proxy.ip = '2001:db8:85a3:8d3:1319:8a2e:370:7348';
  model.proxy.organization = 'Very Long International Organization Name';
  const tree = radar.renderRadar(model, f.ctx), values = texts(tree);
  assert.equal(texts(tree.children[2]).filter(v => v === 'IPPure').length, 1);
  assert.deepEqual(texts(tree.children[1].children.at(-1).children[1]), ['来源', 'IPPure']);
  assert.equal(values.filter(v => v === '机房 / 商业').length, 1);
  assert.equal(values.filter(v => v === 'ChatGPT').length, 1);
  assert.equal(values.includes('网关'), true);
  const ip = walk(tree).find(n => n.text === model.proxy.ip);
  assert.equal(ip.maxLines, 1);
  assert.equal(ip.minScale, 1);
  assert.ok(walk(tree).filter(n => n.type === 'text').every(n => n.maxLines === 1));
  f.ctx.env.RADAR_LAYOUT = 'medium';
  const medium = radar.renderRadar(model, f.ctx);
  assert.equal(texts(medium).some(v => v.includes('…') && v.startsWith('2001:db8:')), true);
  assert.ok(walk(medium).filter(n => n.type === 'text').every(n => n.maxLines === 1));
});

test('IPv4 IPPure endpoint is preferred and IPv6 responses never populate IPv4 quality', async t => {
  const f = setup(t);
  let model = await radar.collectRadar(f.ctx);
  assert.ok(f.calls.some(c => c.url === 'https://my.123169.xyz/v1/info'));
  assert.ok(!f.calls.some(c => c.url.includes('my.ippure.com')));
  assert.equal(model.proxy.score, 18);
  f.state.ip = '2001:db8::1234';
  model = await radar.collectRadar(f.ctx);
  assert.equal(model.proxy.ip, '198.51.100.88');
  assert.equal(model.proxy.score, null);
  assert.equal(model.proxy.residential, null);
  f.state.replies.set('ipwho.is', { status: 200, body: { success: true, ip: '2001:db8::5678', connection: { org: 'Wrong family' } } });
  f.calls.length = 0;
  model = await radar.collectRadar(f.ctx);
  assert.equal(model.proxy.ip, '');
  assert.equal(model.proxy.organization, '');
  assert.equal(serviceCalls(f.calls).length, 0);
});

test('IPv4 mirror failure can fall back to a validated IPv4 official response', async t => {
  const f = setup(t);
  f.state.replies.set('my.123169.xyz', new Error('mirror timeout'));
  const model = await radar.collectRadar(f.ctx);
  assert.equal(model.proxy.ip, f.state.ip);
  assert.equal(model.proxy.score, 18);
  assert.equal(model.proxy.source, 'IPPure');
});

test('service cells keep labels paired with evidence in all sizes', async t => {
  const f = setup(t), model = await radar.collectRadar(f.ctx);
  model.checks.NF.state = 'limited';
  model.checks.DP.state = 'restricted';
  for (const layout of ['medium', 'large']) {
    const tree = radar.renderRadar(model, { env: { RADAR_LAYOUT: layout } });
    const cells = serviceCells(tree);
    assert.deepEqual(cells.map(texts), [
      ['Netflix', '部分'], ['Disney+', '受限'], ['TikTok', 'JP ✓'],
      ['ChatGPT', 'JP'], ['Claude', 'JP'], ['Gemini', 'JP'],
    ]);
    assert.ok(cells.every(cell => cell.direction === (layout === 'large' ? 'row' : 'column')));
  }
  const small = radar.renderRadar(model, { widgetFamily: 'systemSmall' });
  assert.deepEqual(texts(small.children[3]), ['NF 部分', 'DP 受限', 'TK JP ✓', 'GPT JP', 'CL JP', 'GM JP']);
  assert.ok(texts(small).includes(model.proxy.ip));
  assert.ok(!texts(small).includes(model.local.ip));
});
test('score shading handles both endpoints, risk thresholds and unavailable data', async t => {
  const f = setup(t), model = await radar.collectRadar(f.ctx);
  for (const [score, level] of [[0, '低风险'], [39, '低风险'], [40, '中风险'], [69, '中风险'], [70, '高风险'], [100, '高风险'], [null, '无评分']]) {
    model.proxy.score = score;
    const bar = radar.renderRadar(model, f.ctx).children[2];
    assert.ok(texts(bar).includes(score === null ? level : score + ' · ' + level));
    const meter = bar.children.find(c => c.type === 'stack');
    if (score === null) assert.equal(meter, undefined);
    else assert.deepEqual(meter.children.map(c => c.flex), [score, 100 - score].filter(Boolean));
  }
});
test('masking hides all displayed address values without changing detection', async t => {
  const f = setup(t); f.ctx.env.RADAR_MASK_IP = 'true'; f.ctx.env.RADAR_LAYOUT = 'large';
  const tree = await radar.default(f.ctx), content = JSON.stringify(tree);
  for (const ip of [f.state.ip, '192.0.2.18', '192.168.50.128', '192.168.50.1']) assert.equal(content.includes(ip), false, ip);
  assert.equal(texts(tree).includes('203.0.*.*'), true);
});

// Geometry contract, not a claim to emulate iOS font rendering. Reserve 1.2x
// numeric font size per line and check descendants against each explicit box.
function reservedHeight(node) {
  if (node.type === 'text') return node.font.size * 1.2 * node.maxLines;
  if (node.type === 'image') return node.height;
  assert.notEqual(node.type, 'spacer', 'unbounded spacer can consume native row space');
  const heights = (node.children || []).map(reservedHeight);
  const p = node.padding || 0;
  const verticalPadding = Array.isArray(p) ? p[0] + (p.length === 2 ? p[0] : p[2]) : p * 2;
  const needed = verticalPadding + (node.direction === 'row' ? Math.max(0, ...heights)
    : heights.reduce((a, b) => a + b, 0) + Math.max(0, heights.length - 1) * (node.gap || 0));
  if (node.height) assert.ok(needed <= node.height + 0.01, `content ${needed} exceeds reserved ${node.height}: ${texts(node).join('/')}`);
  return node.height || needed;
}

function checkAllocation(node, allocatedHeight) {
  if (!node.children) return;
  const p = node.padding || 0;
  const padding = Array.isArray(p) ? p[0] + (p.length === 2 ? p[0] : p[2]) : p * 2;
  const inner = allocatedHeight - padding;
  if (node.direction === 'row') {
    for (const c of node.children) {
      assert.ok(reservedHeight(c) <= inner + 0.01, `row content exceeds allocation: ${texts(c)}`);
      checkAllocation(c, c.height || inner);
    }
  } else {
    const fixed = node.children.filter(c => !c.flex).reduce((sum, c) => sum + reservedHeight(c), 0);
    const flex = node.children.reduce((sum, c) => sum + (c.flex || 0), 0);
    const remaining = inner - fixed - Math.max(0, node.children.length - 1) * (node.gap || 0);
    for (const c of node.children) {
      const height = c.flex ? remaining * c.flex / flex : reservedHeight(c);
      assert.ok(height + 0.01 >= reservedHeight(c), `flex row is compressed below readable height: ${texts(c)}`);
      checkAllocation(c, height);
    }
  }
}

test('long fields and failure states fit all three native widget height budgets', async t => {
  const f = setup(t), model = await radar.collectRadar(f.ctx);
  model.net.label = 'Very long wireless network name '.repeat(5);
  model.proxy.organization = 'Very long organization name '.repeat(5);
  model.local.location = '很长的地区名称'.repeat(10);
  const offline = await radar.collectRadar(fixture({ allFail: true }).ctx);
  for (const [family, budget] of [['systemSmall', 155], ['systemMedium', 155], ['systemLarge', 329], ['systemExtraLarge', 376]]) {
    for (const data of [model, offline, { ...model, enabled: false }]) {
      const tree = radar.renderRadar(data, { widgetFamily: family });
      assert.ok(reservedHeight(tree) <= budget);
      for (const height of [budget, budget + 15, budget + 47]) checkAllocation(tree, height);
      const title = tree.children[0].children[1];
      assert.equal(title.text, family === 'systemSmall' ? '网络雷达' : '网络诊断雷达');
      assert.equal(title.flex, 1);
      assert.ok(walk(tree).filter(n => n.type === 'text').every(n => n.maxLines === 1 && n.minScale === 1));
      assert.deepEqual(tree.children.filter(c => c.flex), [tree.children[1]]);
      if (data === model && family !== 'systemSmall') {
        for (const value of [model.local.location, model.net.label, model.proxy.organization]) {
          assert.equal(walk(tree).find(n => n.text === value).flex, 1);
        }
      }
    }
  }
});
test('normal pages containing CAPTCHA resources remain usable, real interstitials do not', async t => {
  const f = setup(t), r = await radar.collectRadar(f.ctx);
  for (const id of ['NF', 'DP', 'TK']) assert.equal(r.checks[id].state, 'reachable', id);
  for (const id of ['GPT', 'CL', 'GM']) assert.equal(r.checks[id].state, 'region', id);
  assert.deepEqual(texts(serviceCells(radar.renderRadar(r, f.ctx))[4]), ['Claude', 'JP']);
  f.ctx.script.name = '网络诊断雷达 · 立即检测';
  f.state.replies.set('disney', { status: 403, body: '<html><title>Just a moment...</title><script src="/cdn-cgi/challenge-platform/x"></script></html>' });
  assert.equal((await radar.collectRadar(f.ctx)).checks.DP.reason, 'challenge');
});

test('normal HTTPS redirects follow within the same service with the original policy and no cookies', async t => {
  const f = setup(t);
  f.state.replies.set('=https://www.disneyplus.com/', { status: 302, location: '/welcome' });
  f.state.replies.set('=https://www.netflix.com/title/70143836', { status: 301, location: 'https://www.netflix.com/jp/title/70143836' });
  const r = await radar.collectRadar(f.ctx);
  assert.equal(r.checks.DP.state, 'reachable');
  assert.equal(r.checks.NF.state, 'reachable');
  assert.equal(r.checks.NF.cc, 'JP');
  for (const c of serviceCalls(f.calls)) { assert.equal(c.policy, 'Proxy'); assert.equal(c.credentials, 'omit'); }
});

test('redirect loops, foreign hosts and HTTP downgrades remain bounded unknown results', async t => {
  const f = setup(t); f.ctx.script.name = '网络诊断雷达 · 立即检测';
  for (const location of ['/', 'https://www.disneyplus.com.example.org/', 'http://www.disneyplus.com/', 'https://user@www.disneyplus.com/', 'https://127.0.0.1/']) {
    f.state.replies.set('disney', { status: 302, location }); f.calls.length = 0;
    const r = await radar.collectRadar(f.ctx);
    assert.equal(r.checks.DP.reason, 'redirect');
    assert.equal(f.calls.filter(c => c.url.includes('disney')).length, 1);
  }
});

test('plain HTTP failures and unexpected content retain diagnostic reasons, not a green check', async t => {
  const f = setup(t);
  f.state.replies.set('disney', { status: 403, body: '<html><title>Forbidden</title></html>' });
  f.state.replies.set('tiktok', { status: 429, body: '' });
  f.state.replies.set('gemini', { status: 200, body: '<html><title>Sign in</title></html>' });
  const r = await radar.collectRadar(f.ctx);
  assert.equal(r.checks.DP.reason, 'http_403');
  assert.equal(r.checks.TK.reason, 'rate_limit');
  assert.equal(r.checks.GM.reason, 'unrecognized');
  const cells = serviceCells(radar.renderRadar(r, f.ctx)).map(texts);
  assert.deepEqual(cells[1], ['Disney+', '403']);
  assert.deepEqual(cells[2], ['TikTok', '限流']);
  assert.deepEqual(cells[5], ['Gemini', '解析']);
});

test('backup IP source leaves cache age and disabled state visible', async t => {
  const f = setup(t, { pureFails: true });
  await radar.collectRadar(f.ctx);
  f.state.now += 120_000;
  const model = await radar.collectRadar(f.ctx);
  assert.equal(model.cached, true);
  for (const layout of ['small', 'medium', 'large']) {
    const ctx = { env: { RADAR_LAYOUT: layout } };
    const tree = radar.renderRadar(model, ctx);
    assert.ok(texts(tree).some(v => v.includes('缓存')));
    assert.ok(texts(tree).includes('无评分'));
    if (layout === 'large') assert.ok(texts(tree).includes('ipwho.is'));
    const off = radar.renderRadar({ ...model, cached: false, enabled: false }, ctx);
    assert.deepEqual(texts(off.children[3]), ['服务检测已关闭']);
  }
});

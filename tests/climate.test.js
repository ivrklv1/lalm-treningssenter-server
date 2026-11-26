const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { setTimeout: delay } = require('node:timers/promises');
const { createClimate } = require('../climate');
const { createFlexit } = require('../climate/flexit');
const { createToshiba } = require('../climate/toshiba');
const { createClimateStore } = require('../climate/store');

test('Flexit renews an expired session and issues only read requests to device endpoints', async () => {
  const calls = [];
  const fetch = async (input, options) => {
    const url = new URL(input);
    calls.push(url.pathname);
    if (url.pathname === '/Token') {
      assert.equal(options.method, 'POST');
      assert.equal(options.headers['Ocp-Apim-Subscription-Key'], 'synthetic-subscription');
      if (options.body.get('grant_type') === 'refresh_token') {
        assert.equal(options.body.get('refresh_token'), 'renewal');
        return Response.json({ access_token: 'new-session', expires_in: 3600 });
      }
      assert.equal(options.body.get('username'), 'synthetic-user');
      return Response.json({ access_token: 'old-session', refresh_token: 'renewal', expires_in: 3600 });
    }
    assert.equal(options.method, undefined);
    if (options.headers.Authorization === 'Bearer old-session') {
      return new Response(null, { status: 401 });
    }
    if (url.pathname === '/Plants') {
      return Response.json({ items: [{ id: 'plant', serialNumber: 'serial', isOnline: 'True' }] });
    }
    assert.equal(url.pathname, '/DataPoints/Values');
    const requested = JSON.parse(url.searchParams.get('filterId')).map(point => point.DataPoints);
    const readings = {
      'plant;1!000000004000055': 19.5,
      'plant;1!00000003B000055': 0,
      'plant;1!00000005F000055': 20,
      'plant;1!0020000C2000055': 0.25,
      'plant;1!00200011D000055': 100,
      'plant;1!00200011E000055': 400,
    };
    for (const point of Object.keys(readings)) assert.ok(requested.includes(point));
    return Response.json({ values: Object.fromEntries(Object.entries(readings)
      .map(([point, value]) => [point, { value: { value } }])) });
  };
  const collect = createFlexit({
    username: 'synthetic-user', password: 'synthetic-password', subscriptionKey: 'synthetic-subscription', plantId: 'serial',
  }, fetch);
  assert.deepEqual(await collect(), {
    deviceId: 'plant',
    metrics: { supply_temperature: 19.5, extract_temperature: 20, heater_power: 250, filter_remaining: 75 },
  });
  assert.deepEqual(calls, ['/Token', '/Plants', '/Token', '/Plants', '/DataPoints/Values']);
});

test('Flexit continues collecting when the cloud rejects an optional measurement', async () => {
  const humidity = 'plant;1!000000060000055';
  const supply = 'plant;1!000000004000055';
  let rejected = 0;
  const fetch = async input => {
    const url = new URL(input);
    if (url.pathname === '/Token') return Response.json({ access_token: 'test-token', expires_in: 3600 });
    if (url.pathname === '/Plants') return Response.json({ items: [{ id: 'plant', isOnline: true }] });
    const points = JSON.parse(url.searchParams.get('filterId')).map(point => point.DataPoints);
    if (points.includes(humidity)) {
      rejected += 1;
      return new Response(null, { status: 404 });
    }
    const values = points.includes(supply) ? { [supply]: { value: { value: 19 } } } : {};
    return Response.json({ values });
  };
  const collect = createFlexit({ username: 'test', password: 'test', subscriptionKey: 'test' }, fetch);
  assert.deepEqual((await collect()).metrics, { supply_temperature: 19 });
  assert.ok(rejected > 0);
  const firstPollRejections = rejected;
  assert.deepEqual((await collect()).metrics, { supply_temperature: 19 });
  assert.equal(rejected, firstPollRejections);
});

test('Toshiba reconnects through HTTPS and keeps state and annual energy units distinct', async () => {
  let logins = 0;
  let energyRequests = 0;
  const fetch = async (url, options) => {
    const ok = ResObj => Response.json({ IsSuccess: true, ResObj });
    assert.equal(options.headers['Device-ID'], 'synthetic-device');
    if (url.pathname.endsWith('/Login')) {
      assert.equal(options.method, 'POST');
      assert.equal(JSON.parse(options.body).Username, 'synthetic-user');
      logins += 1;
      return ok({ token_type: 'Bearer', access_token: 'session-' + logins, consumerId: 'consumer-' + logins });
    }
    if (url.pathname.endsWith('/GetConsumerACMapping')) {
      assert.equal(options.method, 'GET');
      assert.equal(url.searchParams.get('consumerId'), 'consumer-1');
      return ok([{ ACList: [{ Id: 'ac', DeviceUniqueId: 'unit', ACModelId: '2', MeritFeature: '0001' }] }]);
    }
    if (url.pathname.endsWith('/GetCurrentACState')) {
      assert.equal(options.method, 'GET');
      assert.equal(url.searchParams.get('ACId'), 'ac');
      assert.equal(url.searchParams.get('consumerId'), 'consumer-' + logins);
      if (logins === 1) return new Response(null, { status: 401 });
      return ok({ ACStateData: '3143183400000400157EFFFFFFFFFFFFFFFF' });
    }
    assert.ok(url.pathname.endsWith('/GetGroupACEnergyConsumption'));
    assert.equal(options.method, 'POST');
    assert.equal(options.headers.Authorization, 'Bearer session-2');
    assert.deepEqual(JSON.parse(options.body).ACDeviceUniqueIdList, ['unit']);
    energyRequests += 1;
    return ok([{ ACDeviceUniqueId: 'unit', EnergyConsumption: [{ Energy: '1250' }, { Energy: 750 }] }]);
  };
  const collect = createToshiba({ username: 'synthetic-user', password: 'synthetic-password', clientId: 'synthetic-device' }, fetch);
  const first = await collect();
  assert.deepEqual(first.metrics, {
    running: false, mode: 'heat', target_temperature: 8, indoor_temperature: 21,
    outdoor_temperature: -1, fan_mode: 'medium', energy_year: 2,
  });
  assert.equal(first.periods.energy_year, first.measuredAt.slice(0, 4) + '-01-01T00:00:00.000Z');
  assert.equal((await collect()).metrics.energy_year, undefined);
  assert.equal(logins, 2);
  assert.equal(energyRequests, 1);
});

test('history survives a new store instance and concurrent writes preserve both readings', async t => {
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'lalm-climate-'));
  t.after(() => fs.rm(dataDir, { recursive: true, force: true }));
  const store = createClimateStore(dataDir);
  const sample = time => ({ measuredAt: time, deviceId: 'test-device', metrics: { indoor_temperature: 19 } });
  const before = sample('2026-11-25T23:55:00.000Z');
  const first = sample('2026-11-26T00:00:00.000Z');
  const second = sample('2026-11-26T00:05:00.000Z');
  await Promise.all([store.save('toshiba', before), store.save('toshiba', first), store.save('toshiba', second)]);
  const reopened = createClimateStore(dataDir);
  assert.deepEqual(await reopened.history('toshiba', before.measuredAt, second.measuredAt), [second, first, before]);
  assert.deepEqual(await reopened.latest('toshiba'), second);
  assert.equal(await reopened.latest('flexit'), null);
});

test('the collector persists one source while the other backs off without exposing secrets', async t => {
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'lalm-climate-poll-'));
  const log = [];
  const fetch = async input => {
    const url = new URL(input);
    if (url.hostname === 'mobileapi.toshibahomeaccontrols.com') {
      return new Response('synthetic-password should never reach logs', { status: 429, headers: { 'Retry-After': '3600' } });
    }
    if (url.pathname === '/Token') return Response.json({ access_token: 'synthetic-token', expires_in: 3600 });
    if (url.pathname === '/Plants') return Response.json({ items: [{ id: 'plant', isOnline: true }] });
    return Response.json({ values: { 'plant;1!000000004000055': { value: { value: 20 } } } });
  };
  const climate = createClimate({
    dataDir, fetch,
    env: {
      CLIMATE_ENABLED: 'true', FLEXIT_USERNAME: 'test-user', FLEXIT_PASSWORD: 'synthetic-password',
      FLEXIT_SUBSCRIPTION_KEY: 'synthetic-key', TOSHIBA_USERNAME: 'test-user', TOSHIBA_PASSWORD: 'synthetic-password',
    },
    logger: { info: (...args) => log.push(args), warn: (...args) => log.push(args) },
  });
  t.after(async () => {
    climate.stop();
    await fs.rm(dataDir, { recursive: true, force: true });
  });
  climate.start();
  let sources;
  for (let attempt = 0; attempt < 40; attempt += 1) {
    ({ sources } = await climate.overview(1));
    if (sources[0].status === 'ok' && sources[1].status === 'error') break;
    await delay(100);
  }
  const [flexit, toshiba] = sources;
  assert.equal(flexit.status, 'ok');
  assert.equal(flexit.history[0].metrics.supply_temperature, 20);
  assert.equal(toshiba.status, 'error');
  assert.equal(toshiba.latest, null);
  assert.ok(Date.parse(toshiba.nextAttemptAt) - Date.parse(toshiba.lastAttemptAt) >= 3_599_000);
  assert.doesNotMatch(JSON.stringify(log), /synthetic-(?:password|key|token)/);
});

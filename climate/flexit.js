const { ClimateError, readJson, selectDevice } = require('./http');

const BASE = 'https://api.climatixic.com';
// ClimatixIC exposes Nordic BACnet Present_Value (0x55) as cloud datapoints.
const POINTS = {
  supply_temperature: [0, 4],
  outdoor_temperature: [0, 1],
  exhaust_temperature: [0, 11],
  extract_temperature: [0, 59],
  extract_temperature_alternate: [0, 95],
  humidity: [0, 96],
  heater_power: [2, 194],
  supply_fan_rpm: [0, 5],
  extract_fan_rpm: [0, 12],
  supply_fan_percent: [1, 3],
  extract_fan_percent: [1, 4],
  ventilation_mode: [19, 361],
  supply_target_home: [2, 1994],
  supply_target_away: [2, 1985],
  filter_runtime: [2, 285],
  filter_limit: [2, 286],
};
const paths = Object.entries(POINTS).map(([name, [type, instance]]) => [
  name,
  `;1!${type.toString(16).padStart(3, '0')}${instance.toString(16).padStart(6, '0')}000055`.toUpperCase(),
]);
const VENTILATION_MODES = {
  1: 'off', 2: 'away', 3: 'home', 4: 'high', 5: 'cooker_hood',
  6: 'fireplace', 7: 'temporary_high',
};

function createFlexit({ username, password, subscriptionKey, plantId }, fetch = globalThis.fetch) {
  const headers = { Accept: 'application/json', 'Ocp-Apim-Subscription-Key': subscriptionKey };
  let token;
  let lastPlant;
  let unsupported = new Set();

  async function requestToken(grant) {
    const result = await readJson(fetch, `${BASE}/Token`, {
      method: 'POST',
      headers: { ...headers, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ ...grant, include_refresh_token: 'true' }),
    });
    if (!result?.access_token || !(Number(result.expires_in) > 0)) throw new ClimateError('invalid_response');
    token = {
      access: result.access_token,
      refresh: result.refresh_token || grant.refresh_token,
      renewAt: Date.now() + Math.max(0, Number(result.expires_in) * 1000 - 30_000),
    };
    return token.access;
  }

  async function accessToken() {
    if (token?.renewAt > Date.now()) return token.access;
    if (token?.refresh) {
      try {
        return await requestToken({ grant_type: 'refresh_token', refresh_token: token.refresh });
      } catch (error) {
        if (![400, 401].includes(error.status)) throw error;
        token = undefined;
      }
    }
    try {
      return await requestToken({ grant_type: 'password', username, password });
    } catch (error) {
      if ([400, 401].includes(error.status)) throw new ClimateError('authentication_failed', error.status);
      throw error;
    }
  }

  async function get(url) {
    async function request() {
      return readJson(fetch, url, { headers: { ...headers, Authorization: `Bearer ${await accessToken()}` } });
    }
    try {
      return await request();
    } catch (error) {
      if (error.status !== 401 || error.code !== 'http_error') throw error;
      if (token) token.renewAt = 0;
      return request();
    }
  }

  async function readPoints(id, requested, missing) {
    if (!requested.length) return {};
    const query = new URLSearchParams({
      filterId: JSON.stringify(requested.map(([, path]) => ({ DataPoints: id + path }))),
    });
    try {
      const result = await get(`${BASE}/DataPoints/Values?${query}`);
      return result?.values || {};
    } catch (error) {
      if (error.status !== 404) throw error;
      // ClimatixIC can reject a complete batch when only one optional point is absent.
      if (requested.length === 1) {
        missing.add(requested[0][1]);
        return {};
      }
      const midpoint = Math.floor(requested.length / 2);
      const left = await readPoints(id, requested.slice(0, midpoint), missing);
      const right = await readPoints(id, requested.slice(midpoint), missing);
      return { ...left, ...right };
    }
  }

  return async function collect() {
    const data = await get(`${BASE}/Plants`);
    if (!Array.isArray(data?.items)) throw new ClimateError('invalid_response');
    const plant = selectDevice(data.items, plantId, (plant, id) =>
      [plant.id, plant.serialNumber, plant.customerPlantId].includes(id));
    if (typeof plant.id !== 'string' || !plant.id) throw new ClimateError('invalid_response');
    if (String(plant.isOnline).toLowerCase() === 'false') throw new ClimateError('device_offline');

    if (lastPlant !== plant.id) {
      lastPlant = plant.id;
      unsupported = new Set();
    }
    const missing = new Set();
    const values = await readPoints(plant.id, paths.filter(([, path]) => !unsupported.has(path)), missing);
    const metrics = {};
    for (const [name, path] of paths) {
      const entry = values[plant.id + path] ?? values[path];
      const value = entry?.value?.value;
      if (Number.isFinite(value)) metrics[name] = name === 'heater_power' ? Math.round(value * 1000) : value;
    }
    if ((metrics.extract_temperature === undefined || metrics.extract_temperature === 0) &&
        metrics.extract_temperature_alternate !== undefined) {
      metrics.extract_temperature = metrics.extract_temperature_alternate;
    }
    delete metrics.extract_temperature_alternate;
    if (metrics.filter_runtime >= 0 && metrics.filter_limit > 0) {
      metrics.filter_remaining = Math.max(0, Math.min(100, Math.round(100 * (1 - metrics.filter_runtime / metrics.filter_limit))));
    }
    delete metrics.filter_runtime;
    delete metrics.filter_limit;
    if (metrics.ventilation_mode !== undefined) {
      metrics.ventilation_mode = VENTILATION_MODES[metrics.ventilation_mode] || metrics.ventilation_mode;
    }
    if (Object.keys(metrics).length) {
      for (const path of missing) unsupported.add(path);
    }
    return { deviceId: plant.id, metrics };
  };
}

module.exports = { createFlexit };

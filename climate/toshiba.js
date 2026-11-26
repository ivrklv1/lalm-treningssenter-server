const { createHash } = require('node:crypto');
const { setTimeout: delay } = require('node:timers/promises');
const { ClimateError, readJson, selectDevice } = require('./http');

const BASE = 'https://mobileapi.toshibahomeaccontrols.com';
const LOGIN = '/api/Consumer/Login';
const MAPPING = '/api/AC/GetConsumerACMapping';
const STATE = '/api/AC/GetCurrentACState';
const ENERGY = '/api/AC/GetGroupACEnergyConsumption';
const MODES = { 0x41: 'auto', 0x42: 'cool', 0x43: 'heat', 0x44: 'dry', 0x45: 'fan' };
const FAN_MODES = { 0x41: 'auto', 0x31: 'quiet', 0x32: 'low', 0x33: 'medium_low', 0x34: 'medium', 0x35: 'medium_high', 0x36: 'high' };
const HOUR = 3_600_000;

function decodeState(hex) {
  if (typeof hex !== 'string' || !/^(?:[0-9a-f]{2}){18,}$/i.test(hex)) {
    throw new ClimateError('invalid_response');
  }
  const bytes = Buffer.from(hex, 'hex');
  function temperature(offset) {
    const value = bytes.readInt8(offset);
    if (value === 126) return -1;
    if ([127, -128, -1].includes(value)) return undefined;
    return value;
  }
  const mode = MODES[bytes[1]];
  const setpoint = temperature(2);
  // The low nibble at offset 6 carries Merit A (4 means the 8 °C heating mode).
  return {
    running: { 0x30: true, 0x31: false }[bytes[0]],
    mode,
    target_temperature: setpoint === undefined ? undefined : setpoint - (mode === 'heat' && (bytes[6] & 15) === 4 ? 16 : 0),
    indoor_temperature: temperature(8),
    outdoor_temperature: temperature(9),
    fan_mode: FAN_MODES[bytes[3]],
  };
}

function createToshiba({ username, password, acId, clientId }, fetch = globalThis.fetch) {
  const deviceId = clientId || createHash('sha256').update(`lalm-climate:${username}`).digest('hex').slice(0, 16);
  let session;
  let device;
  let lastRequestAt = 0;
  let nextEnergyAt = 0;

  async function request(path, { query = {}, body, session: auth } = {}) {
    await delay(Math.max(0, lastRequestAt + 200 - Date.now()));
    lastRequestAt = Date.now();
    const url = new URL(path, BASE);
    url.search = new URLSearchParams(query);
    const headers = { Accept: 'application/json', 'Device-ID': deviceId, 'User-Agent': '' };
    if (auth) headers.Authorization = `${auth.token_type} ${auth.access_token}`;
    if (body) headers['Content-Type'] = 'application/json';
    const result = await readJson(fetch, url, {
      headers,
      method: body ? 'POST' : 'GET',
      body: body ? JSON.stringify(body) : undefined,
    });
    if (result?.IsSuccess === true) return result.ResObj;
    if (result?.StatusCode === 'InvalidUserNameorPassword' ||
        (path === LOGIN && /password|lock/i.test(result?.Message || ''))) {
      throw new ClimateError('authentication_failed');
    }
    throw new ClimateError('invalid_response');
  }

  async function login() {
    try {
      const result = await request(LOGIN, { body: { Username: username, Password: password } });
      if (!result?.access_token || !result.token_type || !result.consumerId) throw new ClimateError('invalid_response');
      return result;
    } catch (error) {
      if ([400, 401].includes(error.status)) throw new ClimateError('authentication_failed', error.status);
      throw error;
    }
  }

  async function authenticated(path, options = {}) {
    session ??= await login();
    const read = () => request(path, {
      ...options,
      session,
      query: { ...(options.consumer && { consumerId: session.consumerId }), ...options.query },
    });
    try {
      return await read();
    } catch (error) {
      if (error.status !== 401) throw error;
      session = undefined;
      session = await login();
      return read();
    }
  }

  async function discover() {
    const groups = await authenticated(MAPPING, { consumer: true });
    if (!Array.isArray(groups)) throw new ClimateError('invalid_response');
    const devices = [...new Map(groups.flatMap(group => group?.ACList || [])
      .filter(candidate => candidate?.Id)
      .map(candidate => [candidate.Id, candidate])).values()];
    return selectDevice(devices, acId, (candidate, id) => [candidate.Id, candidate.DeviceUniqueId]
      .some(value => value != null && String(value) === id));
  }

  async function readEnergy(selected, year) {
    const result = await authenticated(ENERGY, {
      body: {
        ACDeviceUniqueIdList: [selected.DeviceUniqueId],
        FromUtcTime: String(year),
        ToUtcTime: String(year + 1),
        Timezone: 'UTC',
        Type: 'EnergyYear',
      },
    });
    if (!Array.isArray(result)) throw new ClimateError('invalid_response');
    const entries = result.find(entry => entry?.ACDeviceUniqueId === selected.DeviceUniqueId)?.EnergyConsumption;
    if (!Array.isArray(entries) || !entries.length) return undefined;
    const values = entries.map(entry => entry?.Energy);
    if (values.some(value => !/^\d+$/.test(value) || !Number.isSafeInteger(Number(value)))) {
      throw new ClimateError('invalid_response');
    }
    return values.reduce((sum, value) => sum + Number(value), 0);
  }

  return async function collect() {
    device ??= await discover();
    let state;
    try {
      state = await authenticated(STATE, { consumer: true, query: { ACId: device.Id } });
    } catch (error) {
      if (error.status === 404) device = undefined;
      throw error;
    }
    const metrics = decodeState(state?.ACStateData);
    const measuredAt = new Date().toISOString();
    const periods = {};
    let energyError;
    let energyChecked = false;
    // Toshiba advertises energy reporting via bit 0 of MeritFeature on models 2 and 3.
    const hasEnergy = ['2', '3'].includes(String(device.ACModelId)) &&
      /^[0-9a-f]{4}$/i.test(device.MeritFeature) && (parseInt(device.MeritFeature, 16) & 1);
    if (hasEnergy && device.DeviceUniqueId && Date.now() >= nextEnergyAt) {
      nextEnergyAt = Date.now() + HOUR;
      const year = new Date(measuredAt).getUTCFullYear();
      try {
        const energy = await readEnergy(device, year);
        energyChecked = true;
        if (energy !== undefined) {
          metrics.energy_year = energy / 1000;
          periods.energy_year = `${year}-01-01T00:00:00.000Z`;
        }
      } catch (error) {
        nextEnergyAt = Math.max(nextEnergyAt, Date.now() + (error.retryAfterMs || 0));
        energyError = error;
      }
    }
    return { deviceId: String(device.DeviceUniqueId || device.Id), metrics, periods, measuredAt, energyError, energyChecked };
  };
}

module.exports = { createToshiba };

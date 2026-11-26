const { createFlexit } = require('./flexit');
const { createToshiba } = require('./toshiba');
const { ClimateError } = require('./http');
const { createClimateStore } = require('./store');

const MINUTE = 60_000;
const PROVIDERS = [
  {
    id: 'flexit',
    label: 'Flexit Nordic S4',
    create: createFlexit,
    required: ['username', 'password', 'subscriptionKey'],
    env: { username: 'FLEXIT_USERNAME', password: 'FLEXIT_PASSWORD', subscriptionKey: 'FLEXIT_SUBSCRIPTION_KEY', plantId: 'FLEXIT_PLANT_ID' },
  },
  {
    id: 'toshiba',
    label: 'Toshiba Signatur 30',
    create: createToshiba,
    required: ['username', 'password'],
    env: { username: 'TOSHIBA_USERNAME', password: 'TOSHIBA_PASSWORD', acId: 'TOSHIBA_AC_ID', clientId: 'TOSHIBA_CLIENT_ID' },
  },
];

function createClimate({ dataDir, env = process.env, logger = console, fetch = globalThis.fetch }) {
  const store = createClimateStore(dataDir);
  const intervalMinutes = Number(env.CLIMATE_INTERVAL_MINUTES);
  const interval = Number.isInteger(intervalMinutes) && intervalMinutes >= 5 && intervalMinutes <= 60
    ? intervalMinutes * MINUTE : 5 * MINUTE;
  const enabled = env.CLIMATE_ENABLED === 'true';
  let started = false;
  let stopped = false;

  const providers = PROVIDERS.map(provider => {
    const config = Object.fromEntries(Object.entries(provider.env).map(([key, variable]) => [key, env[variable]]));
    const configured = provider.required.every(key => typeof config[key] === 'string' && config[key].trim());
    return {
      id: provider.id,
      label: provider.label,
      collect: enabled && configured ? provider.create(config, fetch) : null,
      status: enabled && Object.values(config).some(Boolean) ? (configured ? 'pending' : 'missing_configuration') : 'disabled',
      failures: 0,
      timer: null,
    };
  });

  function schedule(provider, wait) {
    if (stopped) return;
    provider.nextAttemptAt = new Date(Date.now() + wait).toISOString();
    provider.timer = setTimeout(() => void poll(provider), wait).unref();
  }

  function errorCode(error, fallback) {
    return error instanceof ClimateError ? error.code : fallback;
  }

  async function poll(provider) {
    provider.lastAttemptAt = new Date().toISOString();
    let wait = interval;
    try {
      const result = await provider.collect();
      const metrics = Object.fromEntries(Object.entries(result.metrics).filter(([, value]) =>
        Number.isFinite(value) || typeof value === 'boolean' || typeof value === 'string'));
      if (!Object.keys(metrics).length) throw new ClimateError('no_measurements');
      const measuredAt = result.measuredAt || new Date().toISOString();
      if (stopped) return;
      await store.save(provider.id, { deviceId: result.deviceId, measuredAt, metrics, periods: result.periods || {} });
      if (provider.status !== 'ok') logger.info('[CLIMATE] collection_ok', { provider: provider.id });
      if (result.energyError) {
        provider.energyWarning = errorCode(result.energyError, 'collection_error');
        logger.warn('[CLIMATE] energy_read_failed', {
          provider: provider.id, code: provider.energyWarning, status: result.energyError.status,
        });
      } else if (result.energyChecked) {
        provider.energyWarning = null;
      }
      provider.status = 'ok';
      provider.error = null;
      provider.failures = 0;
    } catch (error) {
      provider.failures += 1;
      provider.status = 'error';
      provider.error = errorCode(error, 'storage_error');
      const backoff = Math.min(60 * MINUTE, interval * 2 ** Math.min(provider.failures - 1, 8));
      const throttle = [403, 429].includes(error.status) ? 30 * MINUTE : 0;
      const authBackoff = provider.error === 'authentication_failed' ? 6 * 60 * MINUTE : 0;
      wait = Math.min(2_147_000_000, Math.max(backoff, throttle, authBackoff, error.retryAfterMs || 0));
      logger.warn('[CLIMATE] collection_failed', { provider: provider.id, code: provider.error, status: error.status, retryInMs: wait });
    } finally {
      schedule(provider, wait);
    }
  }

  function start() {
    if (started || stopped) return;
    started = true;
    for (const provider of providers) {
      if (provider.collect) schedule(provider, 1000);
      if (provider.status === 'missing_configuration') {
        logger.warn('[CLIMATE] missing_configuration', { provider: provider.id });
      }
    }
  }

  function stop() {
    stopped = true;
    for (const provider of providers) clearTimeout(provider.timer);
  }

  async function overview(hours) {
    const now = Date.now();
    const from = new Date(now - hours * 60 * MINUTE).toISOString();
    const to = new Date(now).toISOString();
    const sources = await Promise.all(providers.map(async provider => {
      const { id, label, status, error, energyWarning, lastAttemptAt, nextAttemptAt } = provider;
      const history = await store.history(id, from, to);
      const latest = history[0] || await store.latest(id);
      return {
        id, label, status, error, energyWarning, lastAttemptAt, nextAttemptAt, latest, history,
        stale: latest ? now - Date.parse(latest.measuredAt) > interval * 2 : false,
      };
    }));
    return { enabled, intervalMinutes: interval / MINUTE, sources };
  }

  // Keep the existing tar backup from observing a concurrent climate file replacement.
  const withBackup = operation => enabled ? store.withWriteLock(operation) : operation();
  return { start, stop, overview, withBackup };
}

module.exports = { createClimate };

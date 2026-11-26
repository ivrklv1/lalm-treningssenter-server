class ClimateError extends Error {
  constructor(code, status, retryAfterMs = 0) {
    super(code);
    this.code = code;
    this.status = status;
    this.retryAfterMs = retryAfterMs;
  }
}

async function readJson(fetch, url, options) {
  let response;
  try {
    response = await fetch(url, {
      ...options,
      redirect: 'error',
      signal: AbortSignal.timeout(15_000),
    });
  } catch {
    throw new ClimateError('network_error');
  }
  if (!response.ok) {
    const retryAfter = response.headers.get('retry-after');
    const retryAt = /^\d+$/.test(retryAfter) ? Date.now() + Number(retryAfter) * 1000 : Date.parse(retryAfter);
    const retryAfterMs = Math.max(0, retryAt - Date.now()) || 0;
    throw new ClimateError('http_error', response.status, retryAfterMs);
  }
  try {
    return await response.json();
  } catch {
    throw new ClimateError('invalid_response');
  }
}

function selectDevice(devices, id, matches) {
  const candidates = id ? devices.filter(device => matches(device, id)) : devices;
  if (candidates.length !== 1) throw new ClimateError(candidates.length ? 'multiple_devices' : 'device_not_found');
  return candidates[0];
}

module.exports = { ClimateError, readJson, selectDevice };

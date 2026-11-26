const fs = require('node:fs/promises');
const path = require('node:path');
const { randomUUID } = require('node:crypto');

const DAY = 86_400_000;
const dateKey = time => new Date(time).toISOString().slice(0, 10);

function createClimateStore(dataDir) {
  const root = path.join(dataDir, 'climate');
  const providerDir = provider => path.join(root, provider);
  let previousWrite = Promise.resolve();

  function withWriteLock(operation) {
    const result = previousWrite.then(operation);
    previousWrite = result.catch(() => {});
    return result;
  }

  async function readDay(provider, day) {
    try {
      const data = JSON.parse(await fs.readFile(path.join(providerDir(provider), day + '.json'), 'utf8'));
      if (data.version !== 1 || !Array.isArray(data.samples)) throw new Error('invalid_storage');
      return data.samples;
    } catch (error) {
      if (error.code === 'ENOENT') return [];
      throw error;
    }
  }

  // The collector is the sole writer for each provider on the disk-mounted Render instance.
  async function save(provider, sample) {
    const day = dateKey(sample.measuredAt);
    const directory = providerDir(provider);
    await fs.mkdir(directory, { recursive: true, mode: 0o700 });
    const samples = await readDay(provider, day);
    samples.push(sample);
    const destination = path.join(directory, day + '.json');
    const temporary = path.join(directory, '.' + randomUUID() + '.tmp');
    try {
      await fs.writeFile(temporary, JSON.stringify({ version: 1, samples }), { flag: 'wx', mode: 0o600 });
      await fs.rename(temporary, destination);
    } finally {
      await fs.rm(temporary, { force: true });
    }
  }

  async function history(provider, from, to) {
    const tasks = [];
    const firstDay = Date.parse(dateKey(from));
    const lastDay = Date.parse(dateKey(to));
    for (let day = firstDay; day <= lastDay; day += DAY) {
      tasks.push(readDay(provider, dateKey(day)));
    }
    return (await Promise.all(tasks)).flat()
      .filter(sample => sample.measuredAt >= from && sample.measuredAt <= to)
      .sort((a, b) => b.measuredAt.localeCompare(a.measuredAt));
  }

  async function latest(provider) {
    try {
      const files = await fs.readdir(providerDir(provider));
      const newest = files.filter(file => /^\d{4}-\d{2}-\d{2}\.json$/.test(file)).sort().at(-1);
      if (!newest) return null;
      return (await readDay(provider, newest.slice(0, -5))).at(-1) || null;
    } catch (error) {
      if (error.code === 'ENOENT') return null;
      throw error;
    }
  }

  return { save: (provider, sample) => withWriteLock(() => save(provider, sample)), history, latest, withWriteLock };
}

module.exports = { createClimateStore };

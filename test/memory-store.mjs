/** In-memory stand-in for the Netlify Blobs calls the inbox makes, with versioned conditional writes. Tests only. */
export function memoryStore(entries = []) {
  const data = new Map();
  const versions = new Map();
  let revision = 0;
  const put = (key, value) => { data.set(key, structuredClone(value)); versions.set(key, String(++revision)); return versions.get(key); };
  for (const [key, value] of entries) put(key, value);
  return {
    data,
    get: async (key) => structuredClone(data.get(key) ?? null),
    getWithMetadata: async (key) => data.has(key) ? { data: structuredClone(data.get(key)), etag: versions.get(key) } : null,
    setJSON: async (key, value, options = {}) => {
      if ((options.onlyIfNew && data.has(key)) || (options.onlyIfMatch && versions.get(key) !== options.onlyIfMatch)) return { modified: false };
      return { modified: true, etag: put(key, value) };
    },
    delete: async (key) => { data.delete(key); versions.delete(key); },
    list: async ({ prefix = '' } = {}) => ({ blobs: [...data.keys()].filter((key) => key.startsWith(prefix)).map((key) => ({ key, etag: versions.get(key) })) }),
  };
}

// Works out a Tessh account's auth key in the browser, exactly as the apps do, so the master password never leaves
// this page: Argon2id (the account's salt and cost from /v1/prelogin) over the NFC password, then
// HKDF-SHA256(info "tessh/v1/auth"). Argon2id comes from argon2.js (hash-wasm, MIT); SHA-256 is here so it also
// works on a plain-http address, where the browser's own crypto isn't offered.
(function () {
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
    0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
    0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  function sha256(data) {
    const len = data.length;
    const padded = new Uint8Array(((len + 9 + 63) >> 6) << 6);
    padded.set(data);
    padded[len] = 0x80;
    const view = new DataView(padded.buffer);
    view.setUint32(padded.length - 4, len * 8);
    view.setUint32(padded.length - 8, Math.floor(len / 0x20000000));
    const h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    const w = new Uint32Array(64);
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));
    for (let off = 0; off < padded.length; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let [a, b, c, d, e, f, g, hh] = h;
      for (let i = 0; i < 64; i++) {
        const t1 = (hh + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i]) >>> 0;
        const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
        hh = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    const out = new Uint8Array(32);
    const ov = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) ov.setUint32(i * 4, h[i]);
    return out;
  }

  function hmac(key, data) {
    let k = key.length > 64 ? sha256(key) : key;
    const block = new Uint8Array(64);
    block.set(k);
    const inner = new Uint8Array(64 + data.length);
    const outer = new Uint8Array(64 + 32);
    for (let i = 0; i < 64; i++) { inner[i] = block[i] ^ 0x36; outer[i] = block[i] ^ 0x5c; }
    inner.set(data, 64);
    outer.set(sha256(inner), 64);
    return sha256(outer);
  }

  /** HKDF-SHA256 with an empty salt, 32 bytes out. */
  function hkdf(ikm, info) {
    const prk = hmac(new Uint8Array(32), ikm);
    const infoBytes = new TextEncoder().encode(info);
    const t = new Uint8Array(infoBytes.length + 1);
    t.set(infoBytes);
    t[infoBytes.length] = 1;
    return hmac(prk, t);
  }

  const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const toB64 = (b) => btoa(String.fromCharCode.apply(null, Array.from(b)));

  /** Same limits the apps keep, so a server can't ask for a weak or huge key derivation. */
  const OPS = [3, 10];
  const MEM = [67108864, 1073741824];

  const cache = new Map();

  /** The account's auth key (base64) for this email and master password. */
  async function authKey(email, password) {
    const id = email.trim().toLowerCase() + '\n' + password;
    if (cache.has(id)) return cache.get(id);
    const res = await fetch('/v1/prelogin', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: email.trim() }),
    });
    const pre = await res.json();
    if (!res.ok) throw new Error(pre.message || 'Couldn’t sign in. Try again.');
    const kdf = pre.kdf || {};
    if (kdf.alg !== 'argon2id' || kdf.opslimit < OPS[0] || kdf.opslimit > OPS[1] || kdf.memlimit < MEM[0] || kdf.memlimit > MEM[1]) {
      throw new Error('The server asked for weak password settings, so this page stopped.');
    }
    const master = await window.hashwasm.argon2id({
      password: password.normalize('NFC'),
      salt: fromB64(pre.salt),
      parallelism: 1,
      iterations: kdf.opslimit,
      memorySize: kdf.memlimit / 1024,
      hashLength: 32,
      outputType: 'binary',
    });
    const key = toB64(hkdf(master, 'tessh/v1/auth'));
    cache.set(id, key);
    return key;
  }

  window.TesshAuth = { authKey, _sha256: sha256, _hkdf: hkdf };
})();

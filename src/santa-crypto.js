// Shared by generate.mjs (Node) and the page (inlined). Plain JS, no WebCrypto,
// so the page unlocks over http, https or a local file.
// Scheme: SHA-256 counter-mode keystream + SHA-256 tag (encrypt-then-MAC).
var SantaCrypto = (function () {
  var K = new Uint32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);

  function sha256(bytes) {
    var len = bytes.length, bitLen = len * 8;
    var padLen = ((len + 9 + 63) >> 6) << 6;
    var m = new Uint8Array(padLen);
    m.set(bytes); m[len] = 0x80;
    for (var i = 0; i < 8; i++) m[padLen - 1 - i] = Math.floor(bitLen / Math.pow(2, 8 * i)) & 0xff;
    var H = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
    var W = new Uint32Array(64);
    for (var off = 0; off < padLen; off += 64) {
      for (var t = 0; t < 16; t++) W[t] = (m[off+4*t]<<24)|(m[off+4*t+1]<<16)|(m[off+4*t+2]<<8)|m[off+4*t+3];
      for (t = 16; t < 64; t++) {
        var x = W[t-15], y = W[t-2];
        var s0 = ((x>>>7)|(x<<25)) ^ ((x>>>18)|(x<<14)) ^ (x>>>3);
        var s1 = ((y>>>17)|(y<<15)) ^ ((y>>>19)|(y<<13)) ^ (y>>>10);
        W[t] = (W[t-16] + s0 + W[t-7] + s1) | 0;
      }
      var a=H[0],b=H[1],c=H[2],d=H[3],e=H[4],f=H[5],g=H[6],h=H[7];
      for (t = 0; t < 64; t++) {
        var S1 = ((e>>>6)|(e<<26)) ^ ((e>>>11)|(e<<21)) ^ ((e>>>25)|(e<<7));
        var ch = (e & f) ^ (~e & g);
        var T1 = (h + S1 + ch + K[t] + W[t]) | 0;
        var S0 = ((a>>>2)|(a<<30)) ^ ((a>>>13)|(a<<19)) ^ ((a>>>22)|(a<<10));
        var mj = (a & b) ^ (a & c) ^ (b & c);
        var T2 = (S0 + mj) | 0;
        h=g; g=f; f=e; e=(d+T1)|0; d=c; c=b; b=a; a=(T1+T2)|0;
      }
      H[0]+=a; H[1]+=b; H[2]+=c; H[3]+=d; H[4]+=e; H[5]+=f; H[6]+=g; H[7]+=h;
    }
    var out = new Uint8Array(32);
    for (i = 0; i < 8; i++) { out[4*i]=H[i]>>>24; out[4*i+1]=(H[i]>>>16)&0xff; out[4*i+2]=(H[i]>>>8)&0xff; out[4*i+3]=H[i]&0xff; }
    return out;
  }

  function cat() {
    var n = 0, i; for (i = 0; i < arguments.length; i++) n += arguments[i].length;
    var r = new Uint8Array(n), o = 0;
    for (i = 0; i < arguments.length; i++) { r.set(arguments[i], o); o += arguments[i].length; }
    return r;
  }
  function utf8(s) { return new TextEncoder().encode(s); }
  function norm(c) { return String(c).toUpperCase().replace(/[^A-Z0-9]/g, ""); }
  function b64(u) { var s = ""; for (var i = 0; i < u.length; i++) s += String.fromCharCode(u[i]); return btoa(s); }
  function unb64(s) { var r = atob(s), u = new Uint8Array(r.length); for (var i = 0; i < r.length; i++) u[i] = r.charCodeAt(i); return u; }

  function keys(code) {
    var k = sha256(utf8("fery-santa:" + norm(code)));
    return { enc: sha256(cat(k, [1])), mac: sha256(cat(k, [2])) };
  }
  function xorStream(encKey, nonce, data) {
    var out = new Uint8Array(data.length);
    for (var blk = 0; blk * 32 < data.length; blk++) {
      var ks = sha256(cat(encKey, nonce, [blk >>> 24, (blk >>> 16) & 255, (blk >>> 8) & 255, blk & 255]));
      for (var j = 0; j < 32 && blk * 32 + j < data.length; j++) out[blk*32+j] = data[blk*32+j] ^ ks[j];
    }
    return out;
  }
  function tag(macKey, nonce, ct) { return sha256(cat(macKey, nonce, ct)).slice(0, 16); }

  function encrypt(code, obj, nonce) {
    var k = keys(code), ct = xorStream(k.enc, nonce, utf8(JSON.stringify(obj)));
    return { n: b64(nonce), c: b64(ct), t: b64(tag(k.mac, nonce, ct)) };
  }
  function decrypt(code, entries) {
    var k = keys(code);
    for (var i = 0; i < entries.length; i++) {
      var e = entries[i], nonce = unb64(e.n), ct = unb64(e.c), want = unb64(e.t), got = tag(k.mac, nonce, ct);
      var same = want.length === got.length;
      for (var j = 0; j < got.length; j++) if (got[j] !== want[j]) same = false;
      if (same) return JSON.parse(new TextDecoder().decode(xorStream(k.enc, nonce, ct)));
    }
    return null;
  }
  return { sha256: sha256, norm: norm, encrypt: encrypt, decrypt: decrypt };
})();
if (typeof module !== "undefined") module.exports = SantaCrypto;

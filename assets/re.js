/* FSØC1FØTØUH — reverse engineering desk.
   Everything runs in this tab: the file is read with FileReader, parsed here,
   edited in memory, and handed back as a download. Nothing is uploaded, nothing
   is fetched. Disassembly is Capstone compiled to WebAssembly (assets/re/),
   loaded only when you ask for it. No decompiler: this reads bytes, it does not
   rebuild source. */

/* ---------------- bytes, hashes, entropy ---------------- */

const HEX = "0123456789abcdef";
const hex2 = (b) => HEX[(b >> 4) & 15] + HEX[b & 15];
export const hex = (n, w = 2) => (n >>> 0).toString(16).toUpperCase().padStart(w, "0");

export function sha256(bytes) {
  const K = new Uint32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
  const H = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
  const len = bytes.length, bits = len * 8;
  const withPad = new Uint8Array(((len + 9 + 63) >> 6) << 6);
  withPad.set(bytes);
  withPad[len] = 0x80;
  const dv = new DataView(withPad.buffer);
  dv.setUint32(withPad.length - 8, Math.floor(bits / 4294967296));
  dv.setUint32(withPad.length - 4, bits >>> 0);
  const w = new Uint32Array(64);
  for (let off = 0; off < withPad.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const a = w[i - 15], b = w[i - 2];
      const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
      const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const mj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + mj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }
  let out = "";
  for (let i = 0; i < 8; i++) out += H[i].toString(16).padStart(8, "0");
  return out;
}

const MD5_S = [7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
               4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21];
const MD5_K = new Uint32Array(64).map((_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296));

export function md5(bytes) {
  const len = bytes.length, bits = len * 8;
  const buf = new Uint8Array(((len + 9 + 63) >> 6) << 6);
  buf.set(bytes); buf[len] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(buf.length - 8, bits >>> 0, true);
  dv.setUint32(buf.length - 4, Math.floor(bits / 4294967296), true);
  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476;
  const m = new Uint32Array(16);
  for (let off = 0; off < buf.length; off += 64) {
    for (let i = 0; i < 16; i++) m[i] = dv.getUint32(off + i * 4, true);
    let A = h0, B = h1, C = h2, D = h3;
    for (let i = 0; i < 64; i++) {
      let F, g;
      if (i < 16) { F = (B & C) | (~B & D); g = i; }
      else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) & 15; }
      else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) & 15; }
      else { F = C ^ (B | ~D); g = (7 * i) & 15; }
      const rot = MD5_S[i], k = MD5_K[i];
      const sum = (((A + F) >>> 0) + k + m[g]) >>> 0;
      const rotated = ((sum << rot) | (sum >>> (32 - rot))) >>> 0;
      A = D; D = C; C = B;
      B = (B + rotated) >>> 0;
    }
    h0 = (h0 + A) >>> 0; h1 = (h1 + B) >>> 0; h2 = (h2 + C) >>> 0; h3 = (h3 + D) >>> 0;
  }
  let out = "";
  for (const v of [h0, h1, h2, h3]) for (let i = 0; i < 4; i++) out += hex2((v >>> (i * 8)) & 0xff);
  return out;
}

export function crc32(bytes) {
  let c, crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    c = (crc ^ bytes[i]) & 0xff;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    crc = (crc >>> 8) ^ c;
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function entropy(bytes) {
  if (!bytes.length) return 0;
  const freq = new Uint32Array(256);
  for (let i = 0; i < bytes.length; i++) freq[bytes[i]]++;
  let e = 0;
  for (let i = 0; i < 256; i++) {
    if (!freq[i]) continue;
    const p = freq[i] / bytes.length;
    e -= p * Math.log2(p);
  }
  return e;
}

/* ---------------- readers ---------------- */

class R {
  constructor(bytes) { this.b = bytes; this.v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength); }
  u8(o) { return this.v.getUint8(o); }
  u16(o, le = true) { return this.v.getUint16(o, le); }
  u32(o, le = true) { return this.v.getUint32(o, le); }
  i32(o, le = true) { return this.v.getInt32(o, le); }
  u64(o, le = true) { return Number(this.v.getBigUint64(o, le)); }
  str(o, max) {
    const out = [];
    for (let i = o; i < this.b.length && out.length < max; i++) {
      const c = this.b[i];
      if (!c) break;
      out.push(String.fromCharCode(c));
    }
    return out.join("");
  }
  has(o, n) { return o >= 0 && o + n <= this.b.length; }
}

/* ---------------- PE ---------------- */

import * as RES from "./re/resources.js";

const MACHINE = { 0x14c: "x86", 0x8664: "x86-64", 0x1c0: "ARM", 0xaa64: "ARM64", 0x200: "IA64", 0x1c4: "ARMv7" };
const SUBSYS = { 1: "NATIVE", 2: "GUI", 3: "CUI", 7: "EFI", 9: "WINCE", 10: "EFI-GUI" };
const PE_MAGIC = { 0x10b: "PE32", 0x20b: "PE32+" };

export function parsePE(bytes) {
  const r = new R(bytes);
  if (bytes.length < 0x40 || bytes[0] !== 0x4d || bytes[1] !== 0x5a) return null;
  const peOff = r.u32(0x3c);
  if (!r.has(peOff, 24) || r.u32(peOff) !== 0x00004550) return null;
  const coff = peOff + 4;
  const machine = r.u16(coff);
  const numSections = r.u16(coff + 2);
  const timeDate = r.u32(coff + 4);
  const optSize = r.u16(coff + 16);
  const chars = r.u16(coff + 18);
  const opt = coff + 20;
  const magic = r.u16(opt);
  const is64 = magic === 0x20b;
  const out = {
    kind: PE_MAGIC[magic] || "PE?",
    peOffset: peOff,
    machine, machineName: MACHINE[machine] || "0x" + hex(machine, 4),
    numSections, timeDate, optSize, characteristics: chars,
    imageBase: is64 ? r.u64(opt + 24) : r.u32(opt + 28),
    sectionAlign: r.u32(opt + 32),
    fileAlign: r.u32(opt + 36),
    entryRVA: r.u32(opt + 16),
    sizeOfImage: r.u32(opt + 56),
    sizeOfHeaders: r.u32(opt + 60),
    checksum: r.u32(opt + 64),
    subsystem: r.u16(opt + 68),
    dllChars: r.u16(opt + 70),
    is64,
    dirs: [],
    sections: [],
    imports: [],
    exports: [],
  };
  out.subsystemName = SUBSYS[out.subsystem] || "0x" + hex(out.subsystem, 4);
  out.entry = out.imageBase + out.entryRVA;
  const numDirs = r.u32(opt + (is64 ? 108 : 92));
  const dirBase = opt + (is64 ? 112 : 96);
  for (let i = 0; i < Math.min(numDirs, 16); i++) {
    if (!r.has(dirBase + i * 8, 8)) break;
    out.dirs.push({ index: i, rva: r.u32(dirBase + i * 8), size: r.u32(dirBase + i * 8 + 4) });
  }
  const secBase = opt + optSize;
  for (let i = 0; i < numSections; i++) {
    const o = secBase + i * 40;
    if (!r.has(o, 40)) break;
    const name = r.str(o, 8).replace(/\0+$/, "");
    const vsize = r.u32(o + 8), va = r.u32(o + 12);
    const rawSize = r.u32(o + 16), rawPtr = r.u32(o + 20);
    const ch = r.u32(o + 36);
    const start = Math.min(rawPtr, bytes.length);
    const end = Math.min(rawPtr + rawSize, bytes.length);
    const data = bytes.subarray(start, end);
    out.sections.push({
      name: name || "(unnamed)", vsize, va, rawSize, rawPtr, characteristics: ch,
      exec: !!(ch & 0x20000000), read: !!(ch & 0x40000000), write: !!(ch & 0x80000000),
      code: !!(ch & 0x20), initialized: !!(ch & 0x40), discardable: !!(ch & 0x02000000),
      entropy: entropy(data), bytes: data,
    });
  }
  const secEnd = out.sections.reduce((m, s) => Math.max(m, s.rawPtr + s.rawSize), out.sizeOfHeaders);
  out.overlaySize = Math.max(0, bytes.length - secEnd);
  out.overlayOffset = secEnd;
  out.rvaToOffset = (rva) => {
    if (rva < out.sizeOfHeaders) return rva;
    for (const s of out.sections) {
      const span = Math.max(s.vsize, s.rawSize);
      if (rva >= s.va && rva < s.va + span) {
        const off = rva - s.va + s.rawPtr;
        return off < bytes.length ? off : -1;
      }
    }
    return -1;
  };
  /* imports */
  const impDir = out.dirs.find((d) => d.index === 1);
  if (impDir && impDir.rva) {
    let off = out.rvaToOffset(impDir.rva);
    for (let guard = 0; off > 0 && guard < 512; guard++) {
      if (!r.has(off, 20)) break;
      const oft = r.u32(off), nameRva = r.u32(off + 12), ft = r.u32(off + 16);
      if (!oft && !nameRva && !ft) break;
      const nameOff = out.rvaToOffset(nameRva);
      const dll = nameOff > 0 ? r.str(nameOff, 256) : "?";
      const thunkRva = oft || ft;
      const funcs = [];
      let tOff = out.rvaToOffset(thunkRva);
      const step = is64 ? 8 : 4;
      for (let k = 0; tOff > 0 && k < 4096; k++) {
        if (!r.has(tOff, step)) break;
        const val = is64 ? r.u64(tOff) : r.u32(tOff);
        if (!val) break;
        const ordFlag = is64 ? 0x8000000000000000 : 0x80000000;
        if (is64 ? val >= ordFlag : (val & 0x80000000)) {
          funcs.push({ name: "#" + (val & 0xffff), ordinal: true, off: tOff });
        } else {
          const hintOff = out.rvaToOffset(val);
          funcs.push({ name: hintOff > 0 ? r.str(hintOff + 2, 256) : "?", ordinal: false, off: hintOff });
        }
        tOff += step;
      }
      out.imports.push({ dll, dllOff: nameOff, funcs });
      off += 20;
    }
  }
  /* exports */
  const expDir = out.dirs.find((d) => d.index === 0);
  if (expDir && expDir.rva) {
    const o = out.rvaToOffset(expDir.rva);
    if (o > 0 && r.has(o, 40)) {
      const nNames = r.u32(o + 24), namesRva = r.u32(o + 32), base = r.u32(o + 16);
      const nFuncs = r.u32(o + 20), eatRva = r.u32(o + 28);
      const named = new Map();
      let nOff = out.rvaToOffset(namesRva);
      for (let i = 0; i < Math.min(nNames, 8192) && nOff > 0; i++) {
        const nr = r.u32(nOff + i * 4);
        const so = out.rvaToOffset(nr);
        const ordIdx = r.u16(nOff + nNames * 4 + i * 2);
        if (so > 0) named.set(ordIdx, { name: r.str(so, 256), off: so });
      }
      const eatOff = out.rvaToOffset(eatRva);
      for (let i = 0; i < Math.min(nFuncs, 8192) && eatOff > 0; i++) {
        const fnRva = r.u32(eatOff + i * 4);
        const nm = named.get(i);
        out.exports.push({
          name: nm ? nm.name : "#" + (base + i),
          ordinal: base + i,
          off: nm ? nm.off : -1,
          rva: fnRva,
          forward: fnRva >= expDir.rva && fnRva < expDir.rva + expDir.size,
        });
      }
    }
  }
  return out;
}

/* ---------------- ELF ---------------- */

const ELF_TYPE = { 1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE" };
const ELF_MACH = { 3: "x86", 62: "x86-64", 40: "ARM", 183: "ARM64", 8: "MIPS", 20: "PPC", 21: "PPC64", 243: "RISC-V" };

export function parseELF(bytes) {
  if (bytes.length < 52 || bytes[0] !== 0x7f || bytes[1] !== 0x45 || bytes[2] !== 0x4c || bytes[3] !== 0x46) return null;
  const is64 = bytes[4] === 2;
  const le = bytes[5] !== 2;
  const r = new R(bytes);
  const out = {
    kind: (is64 ? "ELF64" : "ELF32"),
    endian: le ? "LE" : "BE",
    is64, le,
    type: r.u16(16, le), machine: r.u16(18, le),
    entry: is64 ? r.u64(24, le) : r.u32(24, le),
    phoff: is64 ? r.u64(32, le) : r.u32(28, le),
    shoff: is64 ? r.u64(40, le) : r.u32(32, le),
    phentsize: r.u16(is64 ? 54 : 42, le), phnum: r.u16(is64 ? 56 : 44, le),
    shentsize: r.u16(is64 ? 58 : 46, le), shnum: r.u16(is64 ? 60 : 48, le),
    shstrndx: r.u16(is64 ? 62 : 50, le),
    sections: [],
  };
  out.typeName = ELF_TYPE[out.type] || "0x" + hex(out.type, 4);
  out.machineName = ELF_MACH[out.machine] || "0x" + hex(out.machine, 4);
  const strOff = (idx) => {
    if (idx >= out.sections.length) return 0;
    return out.sections[idx].offset;
  };
  const shBase = out.shoff;
  const raw = [];
  for (let i = 0; i < out.shnum; i++) {
    const o = shBase + i * out.shentsize;
    if (!r.has(o, out.shentsize)) break;
    if (is64) {
      raw.push({ nameOff: r.u32(o, le), type: r.u32(o + 4, le), flags: r.u64(o + 8, le),
        addr: r.u64(o + 16, le), offset: r.u64(o + 24, le), size: r.u64(o + 32, le) });
    } else {
      raw.push({ nameOff: r.u32(o, le), type: r.u32(o + 4, le), flags: r.u32(o + 8, le),
        addr: r.u32(o + 12, le), offset: r.u32(o + 16, le), size: r.u32(o + 20, le) });
    }
  }
  const shstr = raw[out.shstrndx] ? raw[out.shstrndx].offset : 0;
  raw.forEach((s) => {
    const name = shstr && s.nameOff ? r.str(shstr + s.nameOff, 64) : "";
    const data = bytes.subarray(s.offset, Math.min(s.offset + s.size, bytes.length));
    out.sections.push({
      name: name || "(unnamed)", va: s.addr, vsize: s.size, rawSize: s.size, rawPtr: s.offset,
      flags: s.flags, type: s.type,
      exec: !!(s.flags & 4), read: !!(s.flags & 2), write: !!(s.flags & 1),
      entropy: entropy(data), bytes: data,
    });
  });
  out.sizeOfHeaders = 64;
  out.overlaySize = 0; out.overlayOffset = bytes.length;
  out.rvaToOffset = (addr) => {
    for (const s of out.sections) {
      if (addr >= s.va && addr < s.va + Math.max(s.vsize, 1)) return addr - s.va + s.rawPtr;
    }
    return -1;
  };
  return out;
}

export function parseAny(bytes) {
  const pe = parsePE(bytes);
  if (pe) return { format: "pe", info: pe };
  const elf = parseELF(bytes);
  if (elf) return { format: "elf", info: elf };
  return { format: "bin", info: null };
}

/* ---------------- strings ---------------- */

export function findStrings(bytes, opts = {}) {
  const min = opts.min || 5;
  const limit = opts.limit || 20000;
  const out = [];
  let run = [], start = 0;
  for (let i = 0; i <= bytes.length; i++) {
    const b = i < bytes.length ? bytes[i] : 0;
    if (b >= 0x20 && b < 0x7f) {
      if (!run.length) start = i;
      run.push(b);
    } else {
      if (run.length >= min) {
        const txt = String.fromCharCode.apply(null, run);
        if (/[A-Za-z0-9]/.test(txt)) {
          out.push({ offset: start, kind: "ascii", text: txt });
          if (out.length >= limit) return out;
        }
      }
      run = [];
    }
  }
  /* UTF-16LE: printable ASCII characters with a zero high byte */
  run = [];
  start = 0;
  for (let i = 0; i + 1 < bytes.length; i += 2) {
    const lo = bytes[i], hi = bytes[i + 1];
    if (hi === 0 && lo >= 0x20 && lo < 0x7f) {
      if (!run.length) start = i;
      run.push(lo);
    } else {
      if (run.length >= 4) {
        const txt = String.fromCharCode.apply(null, run);
        if (/[A-Za-z0-9]/.test(txt)) {
          out.push({ offset: start, kind: "utf16", text: txt });
          if (out.length >= limit) break;
        }
      }
      run = [];
    }
  }
  if (run.length >= 4 && out.length < limit) {
    const tail = String.fromCharCode.apply(null, run);
    if (/[A-Za-z0-9]/.test(tail)) out.push({ offset: start, kind: "utf16", text: tail });
  }
  out.sort((a, b) => a.offset - b.offset);
  return out;
}

/* ---- hex ---- */

/* ---------------- PE checksum ---------------- */

export function peChecksum(bytes, checksumOffset) {
  let sum = 0;
  const len = bytes.length;
  for (let i = 0; i < len; i += 2) {
    if (i === checksumOffset || i === checksumOffset + 2) continue;
    const lo = bytes[i];
    const hi = i + 1 < len ? bytes[i + 1] : 0;
    sum += lo | (hi << 8);
    if (sum > 0xffffffff) sum = (sum & 0xffff) + 1;
  }
  while (sum >> 16) sum = (sum & 0xffff) + (sum >>> 16);
  return (sum + len) >>> 0;
}

/* ---------------- the desk ---------------- */

const $ = (id) => document.getElementById(id);
const L = () => (document.documentElement.lang === "en" ? "en" : "ar");
const T = (ar, en) => (L() === "en" ? en : ar);
const fmtSize = (n) => n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KB" : (n / 1048576).toFixed(2) + " MB";
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const shortHex = (arr) => (arr.length <= 12 ? arr.map(hex2).join(" ") : arr.slice(0, 12).map(hex2).join(" ") + " … +" + (arr.length - 12));

const S = {
  name: "", bytes: null, work: null, format: "bin", info: null, cur: null,
  edits: [], hexPage: 0, tab: "overview", strings: [], strQuery: "", checksumFix: true,
  res: null, resPick: null, icoNew: null, msgRes: null, strNew: "", verMsg: null,
  gate: null, gateSel: null, gateRef: null, gatePrev: null, gateToken: 0, gateRunning: false,
};

function bytesChanged() {
  if (!S.bytes) return 0;
  let n = 0;
  const a = S.bytes, b = S.work;
  const shared = Math.min(a.length, b.length);
  for (let i = 0; i < shared; i++) if (a[i] !== b[i]) n++;
  return n + Math.abs(a.length - b.length);
}

/* re-read everything that depends on the current bytes */
function refreshDerived() {
  const parsed = parseAny(S.work);
  S.cur = parsed.info;
  if (parsed.info) S.info = parsed.info;
  S.res = parsed.format === "pe" ? RES.parseResources(S.work, parsed.info) : null;
  S.strings = findStrings(S.work);
  const pages = Math.max(1, Math.ceil(S.work.length / PAGE));
  if (S.hexPage > pages - 1) S.hexPage = pages - 1;
  S.gate = null;
  S.gateToken = (S.gateToken || 0) + 1;
  S.gatePrev = null;
}

function offOfAddr(addr) {
  const i = S.cur || S.info;
  if (!i || !i.rvaToOffset) return -1;
  return i.rvaToOffset(addr - (i.imageBase || 0));
}

function gotoHex(off) {
  if (off === undefined || off === null || off < 0) return;
  S.hexPage = Math.floor(off / PAGE);
  S.tab = "hex"; renderTabs(); renderPane();
  setTimeout(() => {
    const row = document.querySelector('[data-hoff="' + off + '"]');
    if (row) { row.classList.add("hit"); row.scrollIntoView({ block: "center" }); }
  }, 40);
}

function sectionAt(off) {
  const i = S.cur || S.info;
  if (!i || !i.sections) return null;
  return i.sections.find((s) => off >= s.rawPtr && off < s.rawPtr + s.rawSize) || null;
}

const MAX_BYTES = 64 * 1024 * 1024;

function showDropErr(msg) {
  const el = $("dropErr");
  const drop = $("drop");
  if (!el) return;
  if (!msg) { el.hidden = true; el.textContent = ""; if (drop) drop.classList.remove("bad"); return; }
  el.textContent = msg;
  el.hidden = false;
  if (drop) drop.classList.add("bad");
}

function takeFile(file) {
  if (!file) return;
  showDropErr("");
  if (file.size > MAX_BYTES) {
    showDropErr(T(
      "الملف " + fmtSize(file.size) + " والمكتبة بتشتغل لحد ٦٤ ميجا. جرّب ملف أصغر.",
      "This file is " + fmtSize(file.size) + " and the desk handles up to 64 MB. Try a smaller one."
    ));
    const input = $("file");
    if (input) input.value = "";
    return;
  }
  const reader = new FileReader();
  reader.onload = () => {
    const bytes = new Uint8Array(reader.result);
    const parsed = parseAny(bytes);
    S.name = file.name;
    S.bytes = bytes;
    S.work = new Uint8Array(bytes);
    S.format = parsed.format;
    S.info = parsed.info;
    S.edits = [];
    S.hexPage = 0;
    S.strQuery = "";
    S.strings = findStrings(bytes);
    S.tab = "overview";
    S.cur = parsed.info;
    S.orig = parsed.info;
    S.res = parsed.format === "pe" ? RES.parseResources(bytes, parsed.info) : null;
    S.resPick = null; S.icoNew = null; S.msgRes = null; S.verMsg = null; S.strNew = "";
    S.gate = null; S.gateSel = null; S.gateRef = null; S.gatePrev = null;
    showDropErr("");
    $("drop").hidden = true;
    $("work").hidden = false;
    renderFileBar();
    renderTabs();
    renderPane();
    $("work").scrollIntoView({ behavior: "smooth", block: "start" });
  };
  reader.readAsArrayBuffer(file);
}

function renderFileBar() {
  const size = S.bytes.length;
  $("fname").textContent = S.name;
  $("fmeta").textContent = fmtSize(size) + " · " + size.toLocaleString() + " " + T("بايت", "bytes") + " · " +
    (S.format === "pe" ? S.info.kind + " · " + S.info.machineName : S.format === "elf" ? S.info.kind + " · " + S.info.machineName : T("ملف خام", "raw file"));
  $("fsha").textContent = sha256(S.bytes);
  $("fmd5").textContent = md5(S.bytes);
  $("fcrc").textContent = hex(crc32(S.bytes), 8);
}

function renderTabs() {
  document.querySelectorAll(".re-tab").forEach((t) => {
    const on = t.dataset.pane === S.tab;
    t.setAttribute("aria-selected", on ? "true" : "false");
    t.classList.toggle("on", on);
  });
  document.querySelectorAll(".re-pane").forEach((p) => { p.hidden = p.dataset.pane !== S.tab; });
}

function renderPane() {
  const p = S.tab;
  if (p === "overview") renderOverview();
  else if (p === "resources") renderResources();
  else if (p === "gate") renderGate();
  else if (p === "sections") renderSections();
  else if (p === "imports") renderImports();
  else if (p === "disasm") renderDisasmShell();
  else if (p === "strings") renderStrings();
  else if (p === "hex") renderHex();
  else if (p === "edits") renderEdits();
}

function kv(k, v, mono) {
  return '<div class="re-kv"><span>' + esc(k) + '</span><b' + (mono === false ? "" : ' class="mono"') + ">" + v + "</b></div>";
}

function renderOverview() {
  const el = $("pane-overview");
  const i = S.info;
  const rows = [];
  if (S.format === "pe") {
    const date = new Date(i.timeDate * 1000);
    rows.push(kv(T("الصيغة", "Format"), i.kind + " · " + i.machineName));
    rows.push(kv(T("نقطة الدخول", "Entry point"), "0x" + hex(i.entry, i.is64 ? 16 : 8)));
    rows.push(kv("Image base", "0x" + hex(i.imageBase, i.is64 ? 16 : 8)));
    rows.push(kv(T("النظام الفرعي", "Subsystem"), i.subsystemName));
    rows.push(kv(T("السكاشن", "Sections"), String(i.numSections)));
    rows.push(kv(T("حجم الصورة", "Image size"), "0x" + hex(i.sizeOfImage, 8)));
    rows.push(kv(T("محاذاة الملف", "File align"), "0x" + hex(i.fileAlign, 4)));
    rows.push(kv("TimeDateStamp", date.toISOString().slice(0, 19).replace("T", " ") + " · 0x" + hex(i.timeDate, 8)));
    rows.push(kv(T("الـ checksum في الملف", "Stored checksum"), "0x" + hex(i.checksum, 8)));
    rows.push(kv(T("بيانات زايدة بعد آخر سكشن", "Overlay after last section"), i.overlaySize ? fmtSize(i.overlaySize) : T("مفيش", "none")));
    rows.push(kv("DLLs", String(i.imports.length)));
    rows.push(kv(T("الدوال المستوردة", "Imported functions"), String(i.imports.reduce((n, d) => n + d.funcs.length, 0))));
  } else if (S.format === "elf") {
    rows.push(kv(T("الصيغة", "Format"), i.kind + " · " + i.endian + " · " + i.machineName));
    rows.push(kv(T("النوع", "Type"), i.typeName));
    rows.push(kv(T("نقطة الدخول", "Entry point"), "0x" + hex(i.entry, i.is64 ? 16 : 8)));
    rows.push(kv(T("السكاشن", "Sections"), String(i.sections.length)));
    rows.push(kv(T("برامج التحميل", "Program headers"), String(i.phnum)));
  } else {
    rows.push(kv(T("الصيغة", "Format"), T("مش PE ولا ELF", "Not PE or ELF")));
  }
  rows.push(kv(T("الإنتروبي الكلي", "Overall entropy"), entropy(S.bytes).toFixed(3) + " / 8"));
  rows.push(kv(T("النصوص", "Strings"), String(S.strings.length)));
  const cov = [
    [T("بيتقرا", "Read"), T("الترويسة والسكاشن والاستيراد والتصدير والموارد والنصوص وكل بايت في الملف.",
      "The header, sections, imports, exports, resources, strings and every byte in the file.")],
    [T("بيتعدّل", "Editable"), T("أي بايت في الهيكس، أي نص بنفس طوله أو أقصر، وأي مورد: الأيقونة، معلومات النسخة، وأي عنصر في الشجرة — ولو مكانش في مساحة، الشجرة بتتبني من جديد.",
      "Any byte in the hex view, any string at equal or shorter length, and any resource: the icon, the version info and every item in the tree - rebuilt when it does not fit the space.")],
    [T("مش في الملف", "Not in the file"), T("الكود المصدري والسلوك وقت التشغيل. مفيش فك تجميع لسورس، والبرنامج مش بيتشغّل هنا — بس بيتقرا ويتظبط ويتأكد إنه سليم قبل ما ينزل.",
      "Source code and runtime behaviour. There is no decompilation back to source and the program does not run here - it is read, changed, and checked before it downloads.")],
  ];
  let covH = '<div class="re-cov">' + cov.map(([k, v]) => '<div class="re-covr"><span>' + esc(k) + "</span><p>" + esc(v) + "</p></div>").join("") + "</div>";
  el.innerHTML = '<div class="re-grid">' + rows.join("") + "</div>" + covH +
    '<p class="re-note">' + T("كل الأرقام دي مقروءة من ملفك نفسه، مفيش حاجة مكتوبة جاهزة.",
      "Every number here is read out of your own file. Nothing is canned.") + "</p>";
}

function secKind(s) {
  const n = (s.name || "").toLowerCase();
  if (n.indexOf("rsrc") >= 0) return T("موارد", "resources");
  if (s.exec) return T("كود", "code");
  if (n.indexOf("reloc") >= 0) return T("ترحيل", "relocations");
  if (n.indexOf("data") >= 0 || s.write) return T("بيانات", "data");
  if (n.indexOf("rdata") >= 0) return T("بيانات ثابتة", "read-only data");
  return T("بيانات", "data");
}

function flags(s) {
  const f = [];
  if (s.exec) f.push('<i class="fx">X</i>');
  if (s.write) f.push('<i class="fw">W</i>');
  if (s.read) f.push('<i class="fr">R</i>');
  return f.join("");
}

function bar(e) {
  const pct = Math.max(0, Math.min(100, (e / 8) * 100));
  return '<span class="re-bar"><i style="width:' + pct.toFixed(1) + '%"></i></span>';
}

function renderSections() {
  const el = $("pane-sections");
  const i = S.info;
  if (!i || !i.sections || !i.sections.length) {
    el.innerHTML = '<p class="re-note">' + T("مفيش جدول سكاشن في الملف ده.", "This file has no section table.") + "</p>";
    return;
  }
  let h = '<div class="re-scroll"><table class="re-tbl"><thead><tr>' +
    "<th>" + T("الاسم", "Name") + "</th><th>VA</th><th>" + T("الحجم", "V.Size") + "</th><th>Raw</th><th>" +
    T("الإنتروبي", "Entropy") + "</th><th></th></tr></thead><tbody>";
  i.sections.forEach((s) => {
    h += "<tr class='re-secrow' data-off='" + s.rawPtr + "'><td class='nm'>" + esc(s.name) +
      ' <i class="re-tag">' + esc(secKind(s)) + "</i></td><td class='mono' dir='ltr'>0x" + hex(s.va, 8) + "</td><td class='mono'>" + fmtSize(s.vsize) +
      "</td><td class='mono' dir='ltr'>0x" + hex(s.rawPtr, 6) + "</td><td class='mono' dir='ltr'>" + s.entropy.toFixed(2) + bar(s.entropy) + "</td><td class='fl'>" + flags(s) + "</td></tr>";
  });
  h += "</tbody></table></div>";
  h += '<p class="re-note">' + T("الإنتروبي قرب 8 معناه بيانات مضغوطة أو مشفّرة. X تنفيذ، W كتابة، R قراءة. اضغط على أي سكشن يوديك لأول بايت فيه في الهيكس.",
    "Entropy near 8 means packed or encrypted data. X is execute, W write, R read. Click a section to jump to its first byte in the hex tab.") + "</p>";
  el.innerHTML = h;
  el.querySelectorAll(".re-secrow").forEach((r) => r.addEventListener("click", () => gotoHex(parseInt(r.dataset.off, 10))));
}

function renderImports() {
  const el = $("pane-imports");
  const i = S.info;
  if (S.format !== "pe") {
    el.innerHTML = '<p class="re-note">' + T("جدول الاستيراد بيتقرا في ملفات PE (exe و dll).", "The import table is read from PE files (exe and dll).") + "</p>";
    return;
  }
  if (!i.imports.length) {
    el.innerHTML = '<p class="re-note">' + T("مفيش جدول استيراد في الملف ده.", "This file has no import table.") + "</p>";
    return;
  }
  let h = "";
  i.imports.forEach((d) => {
    h += '<details class="re-imp"><summary><button type="button" class="re-jump mono" data-off="' + (d.dllOff >= 0 ? d.dllOff : "") + '">' +
      esc(d.dll) + "</button><b>" + d.funcs.length + "</b></summary><ul>";
    d.funcs.forEach((f) => {
      h += "<li><button type='button' class='re-jump mono" + (f.ordinal ? " ord" : "") + "' data-off='" + (f.off >= 0 ? f.off : "") + "'>" +
        esc(f.name) + "</button></li>";
    });
    h += "</ul></details>";
  });
  if (i.exports && i.exports.length) {
    h += '<h3 class="re-h3">' + T("المُصدَّر", "Exports") + " (" + i.exports.length + ")</h3><ul class='re-exp'>";
    i.exports.slice(0, 400).forEach((e) => {
      h += "<li><button type='button' class='re-jump mono' data-off='" + (e.off >= 0 ? e.off : "") + "'>" + esc(e.name) +
        ' <i class="re-tag" dir="ltr">#' + e.ordinal + "</i>" + (e.forward ? ' <i class="re-tag" dir="ltr">fwd</i>' : "") + "</button></li>";
    });
    h += "</ul>";
  }
  h += '<p class="re-note">' + T("اضغط على أي دالة أو DLL يوديك للبايتات بتاعتها في الهيكس.",
    "Click any function or DLL to jump to its bytes in the hex tab.") + "</p>";
  el.innerHTML = h;
  el.querySelectorAll(".re-jump").forEach((b) => b.addEventListener("click", () => {
    const off = parseInt(b.dataset.off, 10);
    if (!isNaN(off)) gotoHex(off);
  }));
}

function renderStrings() {
  const el = $("pane-strings");
  const q = S.strQuery.toLowerCase();
  const list = q ? S.strings.filter((s) => s.text.toLowerCase().includes(q)) : S.strings;
  const shown = list.slice(0, 400);
  let h = '<div class="re-strbar"><input id="strq" type="search" value="' + esc(S.strQuery) + '" placeholder="' +
    T("دوّر في النصوص", "Search the strings") + '" data-en-ph="Search the strings" aria-label="' + T("دوّر في النصوص", "Search the strings") + '">' +
    '<span class="re-count">' + list.length.toLocaleString() + " / " + S.strings.length.toLocaleString() +
    " · UTF-16 " + list.filter((x) => x.kind === "utf16").length.toLocaleString() + "</span></div>";
  const room = q && list.length ? list.reduce((m, x) => Math.min(m, x.text.length), 99999) : 0;
  h += '<div class="re-repl"><label>' + T("النص الجديد", "Replace with") + ' <input id="strnew" class="mono" dir="ltr" value="' +
    esc(S.strNew) + '" maxlength="200"></label>' +
    '<button type="button" class="ink" id="strall"' + (q && list.length ? "" : " disabled") + ">" +
    T("استبدل الكل (" + Math.min(list.length, 400) + ")", "Replace all (" + Math.min(list.length, 400) + ")") + "</button>" +
    '<span class="re-count mono">' + (q && list.length ? T("أقصى طول " + room + " حرف", "max " + room + " chars") : T("دوّر الأول", "search first")) + "</span></div>";
  h += '<p class="re-note" id="strmsg"></p>';
  h += '<div class="re-scroll re-strlist">';
  shown.forEach((s) => {
    h += '<div class="re-strrow"><button type="button" class="re-strow" data-off="' + s.offset + '"><span class="mono dim">0x' + hex(s.offset, 6) +
      "</span>" + (s.kind === "utf16" ? '<i class="re-tag" dir="ltr">UTF-16</i>' : "") + '<span class="mono">' + esc(s.text.slice(0, 160)) + "</span></button>" +
      '<button type="button" class="re-mini" data-srep="' + s.offset + '">' + T("استبدل", "Replace") + "</button></div>";
  });
  h += "</div>";
  if (list.length > shown.length) h += '<p class="re-note">' + T("معروض أول ٤٠٠. ضيّق البحث تشوف الباقي.", "First 400 shown. Narrow the search for the rest.") + "</p>";
  el.innerHTML = h;
  const inp = $("strq");
  if (inp) {
    inp.addEventListener("input", () => {
      S.strQuery = inp.value;
      renderStrings();
      const n = $("strq");
      if (n) { n.focus(); n.setSelectionRange(n.value.length, n.value.length); }
    });
  }
  const sn = $("strnew");
  if (sn) sn.addEventListener("input", () => { S.strNew = sn.value; });
  const sa = $("strall");
  if (sa) sa.addEventListener("click", () => applyStringReplace(shown.map((x) => x.offset), S.strNew));
  el.querySelectorAll("[data-srep]").forEach((b) => b.addEventListener("click", () => applyStringReplace([parseInt(b.dataset.srep, 10)], S.strNew)));
  el.querySelectorAll(".re-strow").forEach((b) => {
    b.addEventListener("click", () => {
      const off = parseInt(b.dataset.off, 10);
      S.hexPage = Math.floor(off / 256);
      S.tab = "hex"; renderTabs(); renderPane();
      setTimeout(() => {
        const row = document.querySelector('[data-hoff="' + off + '"]');
        if (row) { row.classList.add("hit"); row.scrollIntoView({ block: "center" }); }
      }, 40);
    });
  });
}

const PAGE = 256;

function renderHex() {
  const el = $("pane-hex");
  const total = S.work.length;
  const pages = Math.max(1, Math.ceil(total / PAGE));
  if (S.hexPage >= pages) S.hexPage = pages - 1;
  if (S.hexPage < 0) S.hexPage = 0;
  const start = S.hexPage * PAGE;
  const end = Math.min(start + PAGE, total);
  let h = '<div class="re-hexnav"><button type="button" class="re-mini" data-hx="-1">◀</button>' +
    '<input id="goto" class="mono" inputmode="numeric" value="0x' + hex(start, 6) + '" aria-label="' + T("اذهب لموقع", "Go to offset") + '">' +
    '<button type="button" class="re-mini" data-hx="1">▶</button>' +
    '<span class="re-count mono">' + (S.hexPage + 1) + " / " + pages + " · 0x" + hex(start, 6) + " – 0x" + hex(Math.max(start, end - 1), 6) + "</span></div>";
  h += '<div class="re-hexwrap"><div class="re-hex">';
  for (let off = start; off < end; off += 16) {
    h += '<div class="re-hrow"><span class="mono off">' + hex(off, 6) + "</span>";
    let ascii = "";
    for (let i = 0; i < 16; i++) {
      const o = off + i;
      if (o >= end) { h += '<span class="b pad"></span>'; ascii += " "; continue; }
      const v = S.work[o];
      const changed = v !== S.bytes[o];
      h += '<button type="button" class="b' + (changed ? " ch" : "") + '" data-hoff="' + o + '">' + hex2(v) + "</button>";
      ascii += v >= 0x20 && v < 0x7f ? esc(String.fromCharCode(v)).replace("&", "&amp;") : ".";
    }
    h += '<span class="asc mono">' + ascii + "</span></div>";
  }
  h += "</div></div>";
  h += '<div class="re-editbar">' +
    '<label>' + T("الموقع", "Offset") + ' <input id="eoff" class="mono" value="0x' + hex(start, 6) + '" inputmode="numeric"></label>' +
    '<label>' + T("بايتات جديدة (هيكس)", "New bytes (hex)") + ' <input id="ebytes" class="mono" placeholder="90 90 90" maxlength="48"></label>' +
    '<button type="button" class="ink" id="eapply">' + T("طبّق", "Apply") + '</button>' +
    '<button type="button" class="re-mini" id="erevert">' + T("رجّع الكل", "Revert all") + "</button></div>";
  h += '<p class="re-note" id="ehint">' + T("اضغط على أي بايت يتحدد، أو اكتب الموقع بنفسك. التعديل بيتم على نسخة في الذاكرة، ملفك الأصلي ما بيتلمسش.",
    "Click any byte to select it, or type the offset. Edits happen on a copy in memory; your original file is never touched.") + "</p>";
  el.innerHTML = h;

  el.querySelectorAll("[data-hx]").forEach((b) => b.addEventListener("click", () => {
    S.hexPage += parseInt(b.dataset.hx, 10); renderHex();
  }));
  const goto = $("goto");
  goto.addEventListener("change", () => {
    const v = parseInt(goto.value.replace(/^0x/i, ""), 16);
    if (!isNaN(v)) { S.hexPage = Math.floor(v / PAGE); renderHex(); }
  });
  el.querySelectorAll(".b[data-hoff]").forEach((b) => b.addEventListener("click", () => {
    const off = parseInt(b.dataset.hoff, 10);
    el.querySelectorAll(".b.sel").forEach((x) => x.classList.remove("sel"));
    b.classList.add("sel");
    $("eoff").value = "0x" + hex(off, 6);
    $("ebytes").focus();
  }));
  $("eapply").addEventListener("click", applyEdit);
  $("erevert").addEventListener("click", revertAll);
  $("ebytes").addEventListener("keydown", (ev) => { if (ev.key === "Enter") applyEdit(); });
}

function applyEdit() {
  const offRaw = $("eoff").value.trim().replace(/^0x/i, "");
  const off = parseInt(offRaw, 16);
  const raw = $("ebytes").value.trim();
  const clean = raw.replace(/[^0-9a-fA-F]/g, "");
  if (isNaN(off) || off < 0 || off >= S.work.length) { flash(T("الموقع مش جوه الملف.", "That offset is outside the file."), true); return; }
  if (!clean.length || clean.length % 2) { flash(T("اكتب بايتات هيكس، كل بايت رقمين.", "Type hex bytes, two digits each."), true); return; }
  const vals = [];
  for (let i = 0; i < clean.length; i += 2) vals.push(parseInt(clean.substr(i, 2), 16));
  if (off + vals.length > S.work.length) { flash(T("التعديل بيعدّي آخر الملف.", "That edit runs past the end of the file."), true); return; }
  const before = Array.from(S.work.slice(off, off + vals.length));
  vals.forEach((v, i) => { S.work[off + i] = v; });
  S.edits.push({ offset: off, before, after: vals.slice(), at: Date.now(), undone: false });
  $("ebytes").value = "";
  renderHex();
  renderStatus();
  flash(T("اتطبّق على النسخة في الذاكرة.", "Applied to the in-memory copy."), false);
}

function revertAll() {
  S.work = new Uint8Array(S.bytes);
  S.edits = [];
  renderHex();
  renderStatus();
}

function flash(msg, bad) {
  ["strmsg", "ehint", "resmsg"].forEach((id) => {
    const h = $(id);
    if (!h) return;
    h.textContent = msg;
    h.classList.toggle("bad", !!bad);
  });
}

/* ---- resources ---- */

const RES_ERR = {
  noresdir: () => T("الملف ده مش فيه دليل موارد.", "This file has no resource directory."),
  nosection: () => T("مش لاقي سكشن الموارد في الملف.", "The resource section was not found in this file."),
  noheaderroom: () => T(
    "جدول السكاشن في الملف ده مليان، مفيش مكان لسكشن جديد. المحرّر مش هيبني ملف نصّه سليم: جرّب تعديل بيمشي في المساحة الموجودة، أو استبدل بمحتوى أصغر.",
    "This file's section table is full, so there is no room to add a section. The desk will not write a half-built file: try a change that fits the space that already exists, or replace with something smaller."
  ),
};

function icoDataUrl(images) {
  const list = (images || []).filter((i) => i && i.bytes && i.bytes.length);
  if (!list.length) return "";
  try {
    const ico = RES.buildIco(list);
    let bin = "";
    const chunk = 0x8000;
    for (let i = 0; i < ico.length; i += chunk) bin += String.fromCharCode.apply(null, ico.subarray(i, i + chunk));
    return "data:image/x-icon;base64," + btoa(bin);
  } catch (e) { return ""; }
}

function groupImages(g) {
  return (g.images || []).filter((i) => i.leaf && i.leaf.bytes && i.leaf.bytes.length).map((i) => ({ ...i, bytes: i.leaf.bytes }));
}

/* every structural change goes through here: log it, swap the bytes, re-read */
function commitStructural(label, detail, out) {
  const before = S.work;
  S.edits.push({
    kind: "struct", label, detail, at: Date.now(), undone: false,
    beforeSize: before.length, afterSize: out.bytes.length, snapshot: before,
    mode: out.mode,
  });
  S.work = out.bytes;
  refreshDerived();
  S.icoNew = null;
  S.msgRes = { bad: false, text: detail };
  renderTabs();
  renderPane();
}

function resOutError(out) {
  const fn = RES_ERR[out.error] || RES_ERR.nosection;
  return fn();
}

function renderResources() {
  const el = $("pane-resources");
  if (S.format !== "pe") {
    el.innerHTML = '<p class="re-note">' + T(
      "الموارد (الأيقونة، معلومات النسخة، المانيفست) بتتقرا من ملفات PE: exe و dll. الملف ده مش PE، فمالوش موارد — بس السكاشن والنصوص والهيكس كلهم موجودين ومتاحين.",
      "Resources (icon, version info, manifest) come from PE files: exe and dll. This file is not a PE, so it has none - its sections, strings and bytes are all still here."
    ) + "</p>";
    return;
  }
  if (!S.res) {
    el.innerHTML = '<p class="re-note">' + T(
      "الملف ده مفيش فيه دليل موارد: مفيش أيقونة ولا معلومات نسخة ولا مانيفست. تقدر تفتح السكاشن والنصوص والهيكس زي العادة.",
      "This file has no resource directory: no icon, no version info, no manifest. Its sections, strings and hex are still all here."
    ) + "</p>";
    return;
  }

  const groups = RES.iconGroups(S.res);
  const leaves = RES.leavesOf(S.res);
  if (!S.resPick && groups.length) S.resPick = groups[0].id;
  let h = "";

  if (S.msgRes) {
    h += '<div class="re-status ' + (S.msgRes.bad ? "bad" : "good") + '"><b>' +
      (S.msgRes.bad ? T("مش هيحصل", "Not done") : T("اتعمل", "Done")) + "</b><span>" + esc(S.msgRes.text) + "</span></div>";
  }

  h += '<div class="re-grid">' +
    kv(T("عناصر الموارد", "Resources"), String(S.res.count)) +
    kv(T("الأنواع", "Types"), String(S.res.types.length)) +
    kv("RVA", "0x" + hex(S.res.dirRVA, 8)) +
    kv(T("حجم الشجرة", "Tree size"), fmtSize(S.res.dirSize)) +
    "</div>";

  /* ---- icon ---- */
  h += '<h3 class="re-h3">' + T("الأيقونة", "Icon") + "</h3>";
  if (!groups.length) {
    h += '<p class="re-note">' + T("الملف ده مفيش فيه أيقونة أصلاً.", "This file carries no icon at all.") + "</p>";
  } else {
    h += '<div class="re-icons">';
    groups.forEach((g) => {
      const url = icoDataUrl(groupImages(g));
      const on = g.id === S.resPick;
      h += '<button type="button" class="re-icard' + (on ? " on" : "") + '" data-g="' + g.id + '" aria-pressed="' + on + '">' +
        '<span class="re-iprev">' + (url ? '<img src="' + url + '" alt="">' : '<i class="re-ino"></i>') + "</span>" +
        "<b>ID " + g.id + "</b>" +
        '<span class="mono dim">' + [...new Set(g.images.map((i) => i.w + "×" + i.h))].join(" · ") + "</span>" +
        (on ? '<em class="re-on">' + T("المختارة", "selected") + "</em>" : "") +
        "</button>";
    });
    h += "</div>";
    h += '<div class="re-resbar">' +
      '<button type="button" class="ink" id="icoPick">' + T("استبدل الأيقونة بملف ICO", "Replace the icon with an ICO file") + "</button>" +
      '<input type="file" id="icoFile" accept=".ico,image/x-icon" hidden>' +
      '<span class="re-count mono">' + T("بيقرا .ico بأي عدد مقاسات", ".ico, any number of sizes") + "</span></div>";

    const g = groups.find((x) => x.id === S.resPick) || groups[0];
    if (S.icoNew) {
      const oldUrl = icoDataUrl(groupImages(g));
      const newUrl = icoDataUrl(S.icoNew.images);
      const oldBytes = groupImages(g).reduce((n, i) => n + i.bytes.length, 0);
      const newBytes = S.icoNew.images.reduce((n, i) => n + i.bytes.length, 0);
      const delta = newBytes - oldBytes;
      h += '<div class="re-cmp">' +
        '<div class="re-cmpc"><span class="re-cmpk">' + T("قبل", "Before") + '</span><span class="re-cmpp">' +
        (oldUrl ? '<img src="' + oldUrl + '" alt="">' : "") + "</span>" +
        '<span class="mono dim">' + g.images.length + T(" مقاس · ", " sizes · ") + fmtSize(oldBytes) + "</span></div>" +
        '<div class="re-cmpc"><span class="re-cmpk">' + T("بعد", "After") + '</span><span class="re-cmpp">' +
        (newUrl ? '<img src="' + newUrl + '" alt="">' : "") + "</span>" +
        '<span class="mono dim">' + S.icoNew.images.length + T(" مقاس · ", " sizes · ") + fmtSize(newBytes) + "</span></div>" +
        "</div>";
      h += '<p class="re-note">' + T(
        "الفرق " + (delta >= 0 ? "+" : "") + delta + " بايت. " +
        (delta <= 0
          ? "هيتركب في نفس المساحة اللي موجودة، مفيش حاجة بتتحرك."
          : "المساحة الحالية مش كفاية، فالسكشن هيتبني من جديد والملف هيكبر " + fmtSize(Math.abs(delta)) + ". بعد البناء بيتقرا تاني ويتأكد إنه سليم قبل التنزيل."),
        "Difference " + (delta >= 0 ? "+" : "") + delta + " bytes. " +
        (delta <= 0
          ? "It fits the space that is already there; nothing moves."
          : "That does not fit, so the resource section is rebuilt and the file grows by about " + fmtSize(Math.abs(delta)) + ". It is re-read and checked before you can save.")
      ) + "</p>";
      h += '<div class="re-resbar"><button type="button" class="ink" id="icoApply">' + T("طبّق الأيقونة", "Apply the icon") + "</button>" +
        '<button type="button" class="re-mini" id="icoCancel">' + T("إلغاء", "Cancel") + "</button></div>";
    }
  }

  /* ---- version info ---- */
  const vl = RES.versionLeaf(S.res);
  h += '<h3 class="re-h3">' + T("معلومات النسخة", "Version info") + "</h3>";
  if (!vl) {
    h += '<p class="re-note">' + T("الملف ده مفيش فيه بلوك معلومات نسخة.", "This file carries no version block.") + "</p>";
  } else {
    const vm = RES.versionModel(RES.parseVersion(vl.bytes));
    const keys = [];
    RES.VERSION_ORDER.forEach((k) => keys.push(k));
    vm.tables.forEach((t) => t.strings.forEach((s) => { if (keys.indexOf(s.key) < 0) keys.push(s.key); }));
    h += '<p class="re-note">' + T(
      "الحقول اللي بتظهر في خصائص الملف في ويندوز. اللي مكتوب جانبه «مش موجود» مش موجود في الملف، ولو كتبت فيه بيتضاف.",
      "These are the fields Windows shows in the file properties. A field marked absent is not in the file; type in it and it is added."
    ) + "</p>";
    h += '<div class="re-vform">';
    keys.forEach((k) => {
      const cur = (vm.tables[0].strings.find((s) => s.key === k) || {}).value;
      const present = vm.tables.some((t) => t.strings.some((s) => s.key === k));
      h += '<label class="re-vrow"><span>' + esc(k) +
        (present ? "" : ' <i class="re-tag">' + T("مش موجود", "absent") + "</i>") + "</span>" +
        '<input class="mono" data-vk="' + esc(k) + '" dir="ltr" value="' + esc(cur === undefined ? "" : cur) + '"></label>';
    });
    h += "</div>";
    const fv = vm.fixed.fileVersion, pv = vm.fixed.productVersion;
    h += '<div class="re-vfix"><span>' + T("رقم نسخة الملف", "File version") + '</span><span class="re-vnums" dir="ltr">' +
      fv.map((n, i) => '<input class="mono" id="fv' + i + '" value="' + n + '" inputmode="numeric" maxlength="5">').join("") +
      '</span><span>' + T("رقم نسخة المنتج", "Product version") + '</span><span class="re-vnums" dir="ltr">' +
      pv.map((n, i) => '<input class="mono" id="pv' + i + '" value="' + n + '" inputmode="numeric" maxlength="5">').join("") +
      "</span></div>";
    h += '<div class="re-resbar"><button type="button" class="ink" id="verApply">' + T("طبّق معلومات النسخة", "Apply the version info") + "</button>" +
      '<span class="re-count mono">' + T("لو النص طال، الشجرة بتتبني من جديد تلقائي", "longer text rebuilds the tree automatically") + "</span></div>";
  }

  /* ---- every leaf ---- */
  h += '<h3 class="re-h3">' + T("كل الموارد", "Every resource") + "</h3>";
  h += '<div class="re-scroll"><table class="re-tbl"><thead><tr><th>' + T("النوع", "Type") + "</th><th>" +
    T("الاسم / ID", "Name / ID") + "</th><th>" + T("اللغة", "Lang") + "</th><th>" + T("الحجم", "Size") + "</th><th>" +
    T("الموقع", "Offset") + "</th><th></th></tr></thead><tbody>";
  leaves.forEach((l, i) => {
    h += "<tr><td class='nm'>" + esc(RES.typeName(l.path[0])) + "</td><td class='mono' dir='ltr'>" + esc(String(l.path[1])) +
      "</td><td class='mono'>" + l.path[2] + "</td><td class='mono'>" + fmtSize(l.bytes.length) +
      "</td><td class='mono' dir='ltr'>" + (l.offset >= 0 ? "0x" + hex(l.offset, 6) : "—") + "</td><td class='fl'>" +
      '<button type="button" class="re-mini" data-lview="' + i + '">' + T("عرض", "View") + "</button>" +
      '<button type="button" class="re-mini" data-lrep="' + i + '">' + T("استبدال", "Replace") + "</button>" +
      '<button type="button" class="re-mini" data-lexp="' + i + '">' + T("تنزيل", "Save") + "</button></td></tr>";
  });
  h += "</tbody></table></div>";
  h += '<input type="file" id="leafFile" hidden>';
  h += '<p class="re-note">' + T(
    "«عرض» بياخدك للبايتات في الهيكس. «استبدال» بيحط مكان المحتوى ده أي ملف تختاره — لو أكبر من المساحة، الشجرة بتتبني من جديد والملف بيتقرا تاني.",
    "View jumps to those bytes in the hex tab. Replace puts any file you pick in that resource's place - if it is bigger than the space, the tree is rebuilt and the file is re-read."
  ) + "</p>";

  el.innerHTML = h;

  el.querySelectorAll("[data-g]").forEach((b) => b.addEventListener("click", () => {
    S.resPick = parseInt(b.dataset.g, 10);
    S.icoNew = null;
    renderResources();
  }));
  const pick = $("icoPick");
  if (pick) pick.addEventListener("click", () => $("icoFile").click());
  const icoFile = $("icoFile");
  if (icoFile) icoFile.addEventListener("change", () => {
    const f = icoFile.files[0];
    if (!f) return;
    const rd = new FileReader();
    rd.onload = () => {
      const ico = RES.parseIco(new Uint8Array(rd.result));
      if (!ico) { S.msgRes = { bad: true, text: T("الملف ده مش .ico سليم.", "That file is not a valid .ico.") }; renderResources(); return; }
      S.icoNew = { name: f.name, images: ico.images };
      S.msgRes = null;
      renderResources();
    };
    rd.readAsArrayBuffer(f);
  });
  const cancel = $("icoCancel");
  if (cancel) cancel.addEventListener("click", () => { S.icoNew = null; renderResources(); });
  const applyIco = $("icoApply");
  if (applyIco) applyIco.addEventListener("click", applyIcon);
  const applyVer = $("verApply");
  if (applyVer) applyVer.addEventListener("click", applyVersion);

  el.querySelectorAll("[data-lview]").forEach((b) => b.addEventListener("click", () => {
    const l = leaves[parseInt(b.dataset.lview, 10)];
    if (l && l.offset >= 0) gotoHex(l.offset);
  }));
  el.querySelectorAll("[data-lexp]").forEach((b) => b.addEventListener("click", () => {
    const l = leaves[parseInt(b.dataset.lexp, 10)];
    if (!l) return;
    const name = RES.typeName(l.path[0]).toLowerCase().replace(/[^a-z0-9]+/g, "-") + "-" + l.path[1] + "-" + l.path[2] + ".bin";
    const blob = new Blob([l.bytes], { type: "application/octet-stream" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = name;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 2000);
  }));
  el.querySelectorAll("[data-lrep]").forEach((b) => b.addEventListener("click", () => {
    S.leafIdx = parseInt(b.dataset.lrep, 10);
    const inp = $("leafFile");
    inp.value = "";
    inp.click();
  }));
  const leafFile = $("leafFile");
  if (leafFile) leafFile.addEventListener("change", () => {
    const f = leafFile.files[0];
    if (!f) return;
    const rd = new FileReader();
    rd.onload = () => replaceLeaf(S.leafIdx, new Uint8Array(rd.result), f.name);
    rd.readAsArrayBuffer(f);
  });
}

function applyIcon() {
  if (!S.icoNew || !S.icoNew.images.length) return;
  const parsed = parseAny(S.work);
  const res = RES.parseResources(S.work, parsed.info);
  if (!res) { S.msgRes = { bad: true, text: resOutError({ error: "noresdir" }) }; renderResources(); return; }
  const groups = RES.iconGroups(res);
  const g = groups.find((x) => x.id === S.resPick) || groups[0];
  if (!g) { S.msgRes = { bad: true, text: T("مفيش أيقونة في الملف.", "There is no icon in this file.") }; renderResources(); return; }
  const leaves = RES.leavesOf(res);
  const usedIds = leaves.filter((l) => l.path[0] === RES.RT.ICON).map((l) => l.path[1]);
  let nextId = (usedIds.length ? Math.max.apply(null, usedIds) : 0) + 1;
  const assigned = S.icoNew.images.map((im, i) => ({ ...im, id: i < g.images.length ? g.images[i].id : nextId++ }));
  assigned.forEach((im) => {
    const key = [RES.RT.ICON, im.id, g.lang].join("/");
    const ex = leaves.find((l) => l.path.join("/") === key);
    if (ex) ex.bytes = im.bytes;
    else leaves.push({ path: [RES.RT.ICON, im.id, g.lang], codepage: 0, bytes: im.bytes });
  });
  const gl = leaves.find((l) => l.path.join("/") === g.path.join("/"));
  gl.bytes = RES.buildGroup(assigned);
  const out = RES.writeResources(S.work, parsed.info, leaves);
  if (out.error) { S.msgRes = { bad: true, text: resOutError(out) }; renderResources(); return; }
  commitStructural(
    T("استبدال الأيقونة", "Icon replaced"),
    T("أيقونة " + assigned.length + " مقاس دخلت مكان أيقونة ID " + g.id + " · " +
      (out.mode === "inplace" ? "في نفس المساحة" : "سكشن موارد جديد") + " · الملف " + fmtSize(out.bytes.length),
      "Icon set of " + assigned.length + " sizes replaced group ID " + g.id + " · " +
      (out.mode === "inplace" ? "in place" : "new resource section") + " · file " + fmtSize(out.bytes.length)),
    out
  );
}

function applyVersion() {
  const parsed = parseAny(S.work);
  const res = RES.parseResources(S.work, parsed.info);
  if (!res) { S.msgRes = { bad: true, text: resOutError({ error: "noresdir" }) }; renderResources(); return; }
  const leaves = RES.leavesOf(res);
  const vl = leaves.find((l) => l.path[0] === RES.RT.VERSION);
  if (!vl) { S.msgRes = { bad: true, text: T("مفيش بلوك معلومات نسخة.", "There is no version block.") }; renderResources(); return; }
  const vm = RES.versionModel(RES.parseVersion(vl.bytes));
  const vals = {};
  document.querySelectorAll("[data-vk]").forEach((inp) => { vals[inp.dataset.vk] = inp.value; });
  let changed = 0;
  vm.tables.forEach((t) => {
    Object.keys(vals).forEach((k) => {
      const cur = t.strings.find((s) => s.key === k);
      if (cur) {
        if (cur.value !== vals[k]) { cur.value = vals[k]; changed++; }
      } else if (vals[k] !== "") {
        t.strings.push({ key: k, value: vals[k] });
        changed++;
      }
    });
  });
  const fv = [0, 1, 2, 3].map((i) => { const el = $("fv" + i); return el ? Math.max(0, Math.min(65535, parseInt(el.value, 10) || 0)) : vm.fixed.fileVersion[i]; });
  const pv = [0, 1, 2, 3].map((i) => { const el = $("pv" + i); return el ? Math.max(0, Math.min(65535, parseInt(el.value, 10) || 0)) : vm.fixed.productVersion[i]; });
  if (fv.join(".") !== vm.fixed.fileVersion.join(".")) changed++;
  if (pv.join(".") !== vm.fixed.productVersion.join(".")) changed++;
  if (!changed) { S.msgRes = { bad: true, text: T("مفيش حاجة اتغيّرت.", "Nothing changed.") }; renderResources(); return; }
  vm.fixed.fileVersion = fv;
  vm.fixed.productVersion = pv;
  vl.bytes = RES.buildVersion(vm);
  const out = RES.writeResources(S.work, parsed.info, leaves);
  if (out.error) { S.msgRes = { bad: true, text: resOutError(out) }; renderResources(); return; }
  commitStructural(
    T("معلومات النسخة", "Version info changed"),
    T(changed + " حقل اتغيّر · البلوك " + fmtSize(vl.bytes.length) + " · " +
      (out.mode === "inplace" ? "في نفس المساحة" : "سكشن موارد جديد") + " · الملف " + fmtSize(out.bytes.length),
      changed + " fields changed · block " + fmtSize(vl.bytes.length) + " · " +
      (out.mode === "inplace" ? "in place" : "new resource section") + " · file " + fmtSize(out.bytes.length)),
    out
  );
}

function replaceLeaf(idx, newBytes, fileName) {
  const parsed = parseAny(S.work);
  const res = RES.parseResources(S.work, parsed.info);
  if (!res) return;
  const leaves = RES.leavesOf(res);
  const l = leaves[idx];
  if (!l) return;
  const oldSize = l.bytes.length;
  l.bytes = newBytes;
  const out = RES.writeResources(S.work, parsed.info, leaves);
  if (out.error) { S.msgRes = { bad: true, text: resOutError(out) }; renderResources(); return; }
  commitStructural(
    T("استبدال مورد: " + RES.typeName(l.path[0]), "Resource replaced: " + RES.typeName(l.path[0])),
    T(esc(fileName) + " دخل مكان " + RES.typeName(l.path[0]) + " / " + l.path[1] + " · " + fmtSize(oldSize) + " → " + fmtSize(newBytes.length) +
      " · " + (out.mode === "inplace" ? "في نفس المساحة" : "سكشن موارد جديد"),
      esc(fileName) + " replaced " + RES.typeName(l.path[0]) + " / " + l.path[1] + " · " + fmtSize(oldSize) + " -> " + fmtSize(newBytes.length) +
      " · " + (out.mode === "inplace" ? "in place" : "new resource section")),
    out
  );
}

/* ---- strings: search and replace ---- */

function applyStringReplace(offsets, text) {
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c < 0x20 || c > 0x7e) {
      flash(T("النص الجديد لازم يكون حروف وأرقام ورموز إنجليزي عادية، بنفس نوع النص اللي في الملف.", "The replacement has to be plain printable ASCII, the same kind of text as in the file."), true);
      return;
    }
  }
  const targets = offsets.map((o) => S.strings.find((s) => s.offset === o)).filter(Boolean);
  if (!targets.length) { flash(T("مفيش نص متحدد.", "No string selected."), true); return; }
  const width = (t) => (t.kind === "utf16" ? 2 : 1);
  const enc = (t) => {
    const out = [];
    for (let i = 0; i < text.length; i++) { out.push(text.charCodeAt(i)); if (width(t) === 2) out.push(0); }
    return out;
  };
  const tooLong = targets.filter((t) => enc(t).length > t.text.length * width(t));
  if (tooLong.length) {
    const room = Math.min.apply(null, targets.map((t) => t.text.length));
    flash(T(
      "مش هينفع: النص الجديد " + bytes.length + " حرف، وأقصر نص في الاختيار " + room + " حرف. البرنامج بيقرا النص من عنوان ثابت، فمينفعش يطول — الباقي بيتملى أصفار ومش بنقص من غير ما نقول. اختار نص أقصر أو بنفس الطول.",
      "Not possible: the replacement is " + bytes.length + " characters and the shortest match is " + room + ". The program reads that text from a fixed address, so it cannot grow - the tail is zero-filled and nothing is silently cut. Use a shorter or equal-length replacement."
    ), true);
    return;
  }
  targets.forEach((t) => {
    const span = t.text.length * width(t);
    const before = Array.from(S.work.slice(t.offset, t.offset + span));
    const encBytes = enc(t);
    const after = encBytes.concat(new Array(span - encBytes.length).fill(0));
    after.forEach((v, i) => { S.work[t.offset + i] = v; });
    S.edits.push({ offset: t.offset, before, after, at: Date.now(), undone: false });
  });
  refreshDerived();
  renderStrings();
  renderStatus();
  flash(T("اتغيّر " + targets.length + " نص. راجعهم في تاب التعديل قبل التنزيل.", targets.length + " strings replaced. Check them in the Edits tab before you save."), false);
}

/* ---- license / feature gate view ---- */

const GATE_WORDS = [
  "trial", "licen", "expir", "activat", "unlock", "subscri", "serial",
  "registrat", "evaluat", "demo", "purchase", "upgrade", "grace", "days left", "nag",
];

function vaOfOffset(off) {
  const i = S.cur || S.info;
  if (!i || !i.sections) return -1;
  const s = i.sections.find((x) => off >= x.rawPtr && off < x.rawPtr + Math.max(x.rawSize, x.vsize, 1));
  if (!s) return -1;
  return (i.imageBase || 0) + s.va + (off - s.rawPtr);
}

function gateHits() {
  const out = [];
  S.strings.forEach((s) => {
    const t = s.text.toLowerCase();
    const word = GATE_WORDS.find((w) => t.indexOf(w) >= 0);
    if (!word) return;
    out.push({ offset: s.offset, kind: s.kind, text: s.text, word, va: vaOfOffset(s.offset) });
  });
  return out;
}

function insTargets(ins) {
  const s = ins.opStr || "";
  const out = [];
  const rip = s.match(/\[rip\s*([+-])\s*0x([0-9a-f]+)\]/i);
  if (rip) {
    const d = parseInt(rip[2], 16) * (rip[1] === "-" ? -1 : 1);
    out.push(ins.address + ins.size + d);
  }
  const abs = s.match(/\[(0x[0-9a-f]+)\]/i);
  if (abs) out.push(parseInt(abs[1], 16));
  const imm = s.match(/\b0x([0-9a-f]{4,})\b/i);
  if (imm) out.push(parseInt(imm[1], 16));
  return out;
}

/* sweep the executable sections once, in windows the wasm engine can take */
async function sweepCode(maxBytes, onProgress) {
  const engine = await import("./re/disasm.js");
  const i = S.cur || S.info;
  if (!i || !i.sections) return [];
  const arch = S.format === "pe"
    ? (i.is64 ? "x64" : "x86")
    : (i.machineName === "x86-64" ? "x64" : i.machineName === "x86" ? "x86" : i.machineName === "ARM64" ? "arm64" : "x86");
  const base = i.imageBase || 0;
  const acc = [];
  let skipped = 0;
  let budget = maxBytes || 262144;
  const secs = i.sections.filter((s) => s.exec && s.rawSize);
  for (const s of secs) {
    if (budget <= 0) break;
    const total = Math.min(s.rawSize, budget);
    let off = s.rawPtr;
    const end = s.rawPtr + total;
    let guard = 0;
    while (off < end && guard++ < 100000) {
      if (onProgress) onProgress(Math.min(1, (off - s.rawPtr + (total ? 0 : 0)) / Math.max(1, end - s.rawPtr)));
      const len = Math.min(32768, end - off);
      const addr = base + s.va + (off - s.rawPtr);
      let want = Math.max(32, Math.ceil(len / 2));
      let r = null;
      for (let attempt = 0; attempt < 6 && !r; attempt++) {
        try {
          r = await engine.disassemble(S.work, { arch, address: addr, offset: off, count: want, length: len });
        } catch (e) {
          want = Math.floor(want / 2);
          if (want < 16) break;
        }
      }
      if (!r || !r.instructions.length) {
        /* the engine could not decode starting here: step over the byte and
           keep going, so one bad spot does not cost the rest of the section */
        skipped += 1;
        off += 1;
        if (skipped > 200000) break;
        continue;
      }
      r.instructions.forEach((x) => acc.push(x));
      const last = r.instructions[r.instructions.length - 1];
      const used = last.address + last.size - addr;
      if (used <= 0) { off += 1; skipped += 1; continue; }
      off += used;
    }
    budget -= total;
  }
  S.gateSkipped = skipped;
  return acc;
}

async function startGateAnalysis() {
  const token = (S.gateToken = (S.gateToken || 0) + 1);
  const hits = gateHits();
  S.gateSkipped = 0;
  const ins = await sweepCode(1048576, (frac) => {
    const el = $("gatestat");
    if (el) el.textContent = T("بحلّل الكود… " + Math.round(frac * 100) + "%", "Reading the code... " + Math.round(frac * 100) + "%");
  });
  if (token !== S.gateToken) return;
  const byTarget = new Map();
  ins.forEach((x, idx) => {
    insTargets(x).forEach((t) => {
      if (!byTarget.has(t)) byTarget.set(t, []);
      byTarget.get(t).push(idx);
    });
  });
  const refs = hits.map((h) => (h.va >= 0 ? byTarget.get(h.va) || [] : []));
  S.gate = { hits, ins, refs, forBytes: S.work.length };
  if (S.tab === "gate") renderGate();
}

function jccInfo(ins) {
  const m = (ins.mnemonic || "").toLowerCase();
  if (!/^j/.test(m) || m === "jmp" || m === "jmpq") return null;
  const b = ins.bytes;
  let invertible = false;
  if (b.length === 2 && b[0] >= 0x70 && b[0] <= 0x7f) invertible = true;
  if (b.length === 6 && b[0] === 0x0f && b[1] >= 0x80 && b[1] <= 0x8f) invertible = true;
  return { mnemonic: m, invertible };
}

const FLAG_WRITERS = /^(cmp|test|add|sub|adc|sbb|and|or|xor|inc|dec|neg|shl|shr|sar|sal|rol|ror|rcl|rcr|imul|mul|bt|bts|btr|btc)$/;
const NO_FLAGS = /^(mov|movabs|lea|push|pop|nop|endbr64|xchg|movzx|movsx|movsxd|cmov\w+|set\w+|cdqe|cwde|cdq|cqo|leave|cltq|bswap|movbe|prefetch\w*)$/;

/* which instruction actually sets the flags this branch reads? */
function feedsBranch(ins, j) {
  for (let k = j - 1; k >= Math.max(0, j - 48); k--) {
    const m = (ins[k].mnemonic || "").toLowerCase();
    if (m === "ret" || m === "retq" || m === "int3" || m === "ud2" || m === "hlt") return { kind: "none" };
    if (NO_FLAGS.test(m)) continue;
    if (!FLAG_WRITERS.test(m)) continue;
    const ops = (ins[k].opStr || "").replace(/\s+/g, "");
    const parts = ops.split(",");
    const zeroing = /^(xor|sub|and)$/.test(m) && parts.length === 2 && parts[0] === parts[1];
    if (m === "cmp" || m === "test") return { kind: "cmp", idx: k, mnemonic: m };
    if (zeroing) return { kind: "zero", idx: k, mnemonic: m };
    return { kind: "flags", idx: k, mnemonic: m };
  }
  return { kind: "none" };
}

/* the comparison that feeds the branch, plus the branch itself */
function decisionWindow(ins, idx) {
  /* the branch that governs the reference: nearest conditional jump before it */
  let jccIdx = -1;
  for (let j = idx; j >= Math.max(0, idx - 60); j--) {
    if (jccInfo(ins[j])) { jccIdx = j; break; }
    const m = (ins[j].mnemonic || "").toLowerCase();
    if (m === "ret" || m === "retq" || m === "int3" || m === "ud2") break;
  }
  if (jccIdx < 0) {
    for (let j = idx; j < Math.min(ins.length, idx + 60); j++) {
      const m = (ins[j].mnemonic || "").toLowerCase();
      if (m === "ret" || m === "retq" || m === "int3" || m === "ud2") break;
      if (jccInfo(ins[j])) { jccIdx = j; break; }
    }
  }
  const feed = jccIdx >= 0 ? feedsBranch(ins, jccIdx) : { kind: "none" };
  const anchor = feed.idx !== undefined ? feed.idx : idx;
  const start = Math.max(0, Math.min(anchor, jccIdx >= 0 ? jccIdx : idx) - 7);
  const end = Math.min(ins.length, Math.max(anchor, jccIdx >= 0 ? jccIdx : idx) + 8);
  return { cmpIdx: feed.kind === "cmp" ? feed.idx : -1, flagsIdx: feed.kind === "flags" ? feed.idx : -1, zeroIdx: feed.kind === "zero" ? feed.idx : -1, feedKind: feed.kind, jccIdx, start, end };
}

function renderGate() {
  const el = $("pane-gate");
  if (S.format === "bin") {
    el.innerHTML = '<p class="re-note">' + T("الملف ده مش PE ولا ELF، فمفيش كود أقراه.", "This file is neither PE nor ELF, so there is no code to read.") + "</p>";
    return;
  }
  let h = '<div class="re-cov"><div class="re-covr"><span>' + T("إيه ده", "What this is") + "</span><p>" +
    T("قراءة ثابتة للملف: بتلاقي النصوص اللي حوالين الترخيص والتجربة والتفعيل، والإشارة المباشرة لكل نص في الكود، والمقارنة والفرع اللي بياخد القرار. انت اللي بتقلب الفرع بإيدك — مفيش زرار بيفتح حاجة لوحده.",
      "A static read of the file: the strings around licensing, trials and activation, the direct code reference to each one, and the comparison plus the branch that makes the decision. You flip the branch yourself - nothing unlocks anything on its own.") +
    "</p></div></div>";

  if (!S.gate) {
    h += '<p class="re-note" id="gatestat">' + T("بحلّل الكود… أول مرة بياخد ثانية أو اتنين.", "Reading the code... the first pass takes a second or two.") + "</p>";
    el.innerHTML = h;
    if (!S.gateRunning) { S.gateRunning = true; startGateAnalysis().then(() => { S.gateRunning = false; }).catch(() => { S.gateRunning = false; }); }
    return;
  }

  const hits = S.gate.hits;
  h += '<div class="re-grid">' + kv(T("نصوص ليها علاقة", "Matching strings"), String(hits.length)) +
    kv(T("تعليمات اتقرأت", "Instructions read"), S.gate.ins.length.toLocaleString()) +
    kv(T("إشارات مباشرة", "Direct references"), String(S.gate.refs.reduce((n, r) => n + r.length, 0))) +
    kv(T("بايتات مش قابلة للفك", "Undecodable bytes"), String(S.gateSkipped || 0)) + "</div>";

  if (!hits.length) {
    h += '<p class="re-note">' + T("مفيش نص فيه كلمة من كلمات الترخيص. جرّب تدوّر بنفسك في تاب النصوص.",
      "No string matches the licensing words. Try your own search in the Strings tab.") + "</p>";
    el.innerHTML = h;
    return;
  }

  h += '<h3 class="re-h3">' + T("النصوص", "The strings") + "</h3>";
  h += '<div class="re-scroll"><table class="re-tbl"><thead><tr><th>' + T("النص", "Text") + "</th><th>" +
    T("الكلمة", "Word") + "</th><th>" + T("الموقع", "Offset") + "</th><th>" + T("العنوان", "Address") + "</th><th>" +
    T("إشارات", "Refs") + "</th></tr></thead><tbody>";
  hits.slice(0, 200).forEach((hit, i) => {
    const n = S.gate.refs[i].length;
    const on = S.gateSel === i;
    h += "<tr class='" + (on ? "on" : "") + "' data-hit='" + i + "'><td class='nm'>" + esc(hit.text.slice(0, 70)) +
      (hit.kind === "utf16" ? ' <i class="re-tag">UTF-16</i>' : "") + "</td><td>" + esc(hit.word) +
      "</td><td class='mono' dir='ltr'>0x" + hex(hit.offset, 6) + "</td><td class='mono' dir='ltr'>0x" + hex(hit.va, hit.va > 0xffffffff ? 12 : 8) +
      "</td><td class='mono'>" + (n ? n : "—") + "</td></tr>";
  });
  h += "</tbody></table></div>";
  if (hits.length > 200) h += '<p class="re-note">' + T("معروض أول ٢٠٠ نص.", "First 200 strings shown.") + "</p>";

  const sel = S.gateSel;
  if (sel !== null && sel !== undefined && hits[sel]) {
    const hit = hits[sel];
    const refs = S.gate.refs[sel];
    h += '<h3 class="re-h3">' + T("مين بيشاور على النص ده", "What references it") + "</h3>";
    if (!refs.length) {
      h += '<p class="re-note">' + T("مفيش إشارة مباشرة. العنوان ممكن يكون محسوب بطريقة غير مباشرة (جدول أو حساب)، وده مش هيتلقط بقراءة ثابتة.",
        "No direct reference. The address may be computed indirectly (a table or arithmetic), which a static read cannot follow.") + "</p>";
    } else {
      h += '<div class="re-repl">';
      refs.slice(0, 40).forEach((idx) => {
        const x = S.gate.ins[idx];
        const on = S.gateRef === idx;
        h += '<button type="button" class="re-mini' + (on ? " on" : "") + '" data-ref="' + idx + '"><span class="mono" dir="ltr">0x' +
          hex(x.address, 8) + " · " + esc(x.mnemonic) + " " + esc((x.opStr || "").slice(0, 30)) + "</span></button>";
      });
      h += "</div>";
    }

    if (S.gateRef !== null && S.gateRef !== undefined && S.gate.ins[S.gateRef]) {
      const idx = S.gateRef;
      const w = decisionWindow(S.gate.ins, idx);
      h += '<h3 class="re-h3">' + T("القرار", "The decision") + "</h3>";
      if (w.feedKind === "cmp") {
        h += '<p class="re-note">' + T("السطر المعلّم بالأحمر هو المقارنة اللي بتحدد الأعلام، والفرع اللي بعدها هو اللي بياخد القرار. الفرع ده هو البوابة.",
          "The red line is the comparison that sets the flags; the branch below it is what makes the decision. That branch is the gate.") + "</p>";
      } else if (w.feedKind === "flags") {
        h += '<p class="re-note">' + T("مفيش cmp أو test هنا: الأعلام جاية من العملية الحسابية المعلّمة، والفرع بيقرا نتيجتها.",
          "No cmp or test here: the flags come from the marked arithmetic, and the branch reads its result.") + "</p>";
      } else if (w.feedKind === "zero") {
        h += '<p class="re-note bad">' + T("الفرع ده مش مقارنة: الأعلام جاية من تصفير ثابت (زي xor r,r) قبل الفرع مباشرة، فالفرع بيتقرر على قيمة ثابتة. مش هعلّم حاجة كأنها مقارنة.",
          "This branch is not a comparison: the flags come from a constant zeroing (xor r,r) right before it, so the branch reads a fixed value. Nothing is marked as a comparison here.") + "</p>";
      } else {
        h += '<p class="re-note bad">' + T("مش لاقي تعليمة بتحدد أعلام الفرع ده في النافذة دي. مش هخمّن وأعلّم حاجة غلط — الفرع ظاهر تحت وانت تقدر تقراه وتغيّره.",
          "No instruction that sets this branch's flags is in this window. I will not guess and mark the wrong row - the branch is shown below and you can read and change it.") + "</p>";
      }
      h += '<div class="re-scroll"><table class="re-tbl dis"><thead><tr><th>' + T("العنوان", "Address") + "</th><th>" +
        T("البايتات", "Bytes") + "</th><th>" + T("التعليمة", "Instruction") + "</th><th></th></tr></thead><tbody>";
      for (let j = w.start; j < w.end; j++) {
        const x = S.gate.ins[j];
        const isCmp = j === w.cmpIdx || j === w.flagsIdx;
        const isJcc = j === w.jccIdx;
        const isZero = j === w.zeroIdx;
        const isRef = j === idx;
        const cls = isJcc ? "gatejcc" : isCmp ? "gatecmp" : isZero ? "gatezero" : isRef ? "gateref" : "";
        h += "<tr class='" + cls + "'><td class='mono dim' dir='ltr'>0x" + hex(x.address, 8) +
          "</td><td class='mono dim' dir='ltr'>" + Array.from(x.bytes).map(hex2).join(" ") +
          "</td><td class='mono ins' dir='ltr'>" + esc(x.mnemonic) + (x.opStr ? " <span class='ops'>" + esc(x.opStr) + "</span>" : "") +
          "</td><td class='fl'>" + (isJcc ? '<button type="button" class="re-mini" data-flip="' + j + '">' + T("اقلب الفرع", "Flip the branch") + "</button>" +
            '<button type="button" class="re-mini" data-nop="' + j + '">' + T("شيل الفرع", "Nop it out") + "</button>" : "") + "</td></tr>";
      }
      h += "</tbody></table></div>";

      if (S.gatePrev) {
        h += '<div class="re-gprev"><b>' + T("قبل التطبيق: ", "Before you apply: ") + esc(S.gatePrev.label) + "</b>" +
          '<span class="mono" dir="ltr">0x' + hex(S.gatePrev.offset, 6) + " · " + S.gatePrev.before.map(hex2).join(" ") +
          " → " + S.gatePrev.after.map(hex2).join(" ") + "</span>" +
          '<span class="re-resbar"><button type="button" class="ink" id="gateApply">' + T("طبّق", "Apply") + "</button>" +
          '<button type="button" class="re-mini" id="gateCancel">' + T("إلغاء", "Cancel") + "</button></span></div>";
      }
      h += '<p class="re-note">' + T("التعديل بيدخل في نفس مسار التعديل العادي: بيتسجل في تاب التعديل، الملف بيتقرا تاني، ولو مش سليم مش هينزل.",
        "The change goes through the normal edit path: logged in the Edits tab, the file re-read, and it will not download if it is not valid.") + "</p>";
    }
  }

  el.innerHTML = h;

  el.querySelectorAll("[data-hit]").forEach((r) => r.addEventListener("click", () => {
    const i = parseInt(r.dataset.hit, 10);
    S.gateSel = S.gateSel === i ? null : i;
    S.gateRef = null; S.gatePrev = null;
    renderGate();
  }));
  el.querySelectorAll("[data-ref]").forEach((b) => b.addEventListener("click", () => {
    const idx = parseInt(b.dataset.ref, 10);
    S.gateRef = S.gateRef === idx ? null : idx;
    S.gatePrev = null;
    renderGate();
  }));
  el.querySelectorAll("[data-flip]").forEach((b) => b.addEventListener("click", () => prepBranch(parseInt(b.dataset.flip, 10), "flip")));
  el.querySelectorAll("[data-nop]").forEach((b) => b.addEventListener("click", () => prepBranch(parseInt(b.dataset.nop, 10), "nop")));
  const ap = $("gateApply");
  if (ap) ap.addEventListener("click", applyGatePatch);
  const cc = $("gateCancel");
  if (cc) cc.addEventListener("click", () => { S.gatePrev = null; renderGate(); });
}

function prepBranch(idx, mode) {
  const x = S.gate.ins[idx];
  const off = offOfAddr(x.address);
  if (off < 0) return;
  const before = Array.from(S.work.slice(off, off + x.size));
  let after = null;
  let label = "";
  if (mode === "nop") {
    after = before.map(() => 0x90);
    label = T("شيل الفرع: " + x.mnemonic + " بقى nop", "Branch removed: " + x.mnemonic + " becomes nop");
  } else {
    const j = jccInfo(x);
    if (!j || !j.invertible) { flash(T("الفرع ده مش من النوع اللي ينقلب بأمان.", "This branch is not one that can be safely inverted."), true); return; }
    after = before.slice();
    if (before.length === 2) after[0] = before[0] ^ 1;
    else after[1] = before[1] ^ 1;
    label = T("قلب الفرع: " + x.mnemonic + " بقى " + (before.length === 2 ? ((before[0] ^ 1) === 0x74 ? "je" : "jne") : "نوعه المعاكس"),
      "Branch flipped: " + x.mnemonic + " becomes its opposite");
  }
  S.gatePrev = { offset: off, before, after, label, idx };
  renderGate();
}

function applyGatePatch() {
  const p = S.gatePrev;
  if (!p) return;
  p.after.forEach((v, i) => { S.work[p.offset + i] = v; });
  S.edits.push({ offset: p.offset, before: p.before, after: p.after.slice(), at: Date.now(), undone: false });
  S.gatePrev = null;
  S.gate = null;
  refreshDerived();
  S.tab = "edits";
  renderTabs();
  renderPane();
}

/* ---- edits ---- */

function renderEdits() {
  const el = $("pane-edits");
  let h = '<div id="status" class="re-status"></div>';
  if (!S.edits.length) {
    h += '<p class="re-note">' + T("لسه مفيش تعديل. روح على تاب الهيكس، اضغط على بايت، واكتب اللي عايزه.",
      "No edits yet. Open the Hex tab, click a byte, and type what you want.") + "</p>";
  } else {
    h += '<div class="re-scroll"><table class="re-tbl"><thead><tr><th>' + T("الموقع", "Offset") + "</th><th>" + T("قبل", "Before") +
      "</th><th>" + T("بعد", "After") + "</th><th>" + T("السكشن", "Section") + "</th><th></th></tr></thead><tbody>";
    S.edits.forEach((e, i) => {
      if (e.kind === "struct") {
        h += "<tr class='" + (e.undone ? "undone" : "") + "'><td class='mono' dir='ltr'>" + T("بناء", "rebuild") +
          "</td><td colspan='2'>" + esc(e.label) + " · " + fmtSize(e.beforeSize) + " → " + fmtSize(e.afterSize) +
          "</td><td>" + esc(e.detail || "") + "</td><td>" + (e.undone ? T("مرجّع", "undone") :
          '<button type="button" class="re-mini" data-undo="' + i + '">' + T("رجّع", "Undo") + "</button>") + "</td></tr>";
        return;
      }
      const sec = sectionAt(e.offset);
      h += "<tr class='" + (e.undone ? "undone" : "") + "'><td class='mono' dir='ltr'>0x" + hex(e.offset, 6) + "</td><td class='mono' dir='ltr'>" +
        shortHex(e.before) + "</td><td class='mono' dir='ltr'>" + shortHex(e.after) + "</td><td>" +
        (sec ? esc(sec.name) : "—") + "</td><td>" + (e.undone ? T("مرجّع", "undone") :
        '<button type="button" class="re-mini" data-undo="' + i + '">' + T("رجّع", "Undo") + "</button>") + "</td></tr>";
    });
    h += "</tbody></table></div>";
  }
  h += '<div class="re-dl"><label class="re-check"><input type="checkbox" id="fixsum"' + (S.checksumFix ? " checked" : "") + "> " +
    T("صلّح الـ checksum بتاع PE في النسخة اللي بتنزل", "Fix the PE checksum in the downloaded copy") + "</label>" +
    '<button type="button" class="ink big" id="dl">' + T("نزّل النسخة المعدّلة", "Download the modified copy") + "</button>" +
    '<p class="re-note">' + T("بينزل ملف جديد باسم " + esc(S.name || "") + "-patched. الأصلي زي ما هو.",
      "Saves a new file named " + esc(S.name || "") + "-patched. The original stays as it is.") + "</p></div>";
  el.innerHTML = h;
  $("fixsum").addEventListener("change", (e) => { S.checksumFix = e.target.checked; });
  el.querySelectorAll("[data-undo]").forEach((b) => b.addEventListener("click", () => {
    const idx = parseInt(b.dataset.undo, 10);
    const e = S.edits[idx];
    const later = S.edits.slice(idx + 1).some((x) => !x.undone);
    if (later) { flash(T("فيه تعديلات بعد ده. رجّعها من الآخر الأول.", "There are edits after this one. Undo from the end first."), true); return; }
    if (e.kind === "struct") {
      S.work = new Uint8Array(e.snapshot);
      e.undone = true;
      refreshDerived();
      renderEdits(); renderStatus();
      return;
    }
    if (e.offset + e.before.length > S.work.length) { flash(T("التعديل ده مش جوه الملف الحالي.", "That edit no longer fits the current file."), true); return; }
    e.before.forEach((v, i) => { S.work[e.offset + i] = v; });
    e.undone = true;
    renderEdits(); renderStatus();
  }));
  $("dl").addEventListener("click", download);
  renderStatus();
}

function verify() {
  const parsed = parseAny(S.work);
  const changed = bytesChanged();
  const orig = S.orig || S.info;
  const out = { ok: true, changed, parsed, lines: [] };
  if (S.format === "pe") {
    if (parsed.format !== "pe") { out.ok = false; out.lines.push(T("الترويسة بقت غير صالحة: الملف مش PE بعد التعديل.", "The header no longer parses: the file is not a PE any more.")); }
    else {
      out.lines.push(T("PE32 سليم بعد التعديل · ", "Still a valid PE · ") + parsed.info.kind + " · " + parsed.info.numSections + " " + T("سكشن", "sections"));
      if (orig && parsed.info.entry !== orig.entry) out.lines.push(T("نقطة الدخول اتغيّرت: 0x", "Entry point changed: 0x") + hex(parsed.info.entry, 8));
      if (S.res) {
        const r2 = RES.parseResources(S.work, parsed.info);
        if (!r2) { out.ok = false; out.lines.push(T("الموارد اختفت بعد التعديل.", "The resources are gone after this edit.")); }
        else {
          out.lines.push(T("الموارد: " + r2.count + " عنصر", "Resources: " + r2.count));
          const gs = RES.iconGroups(r2);
          if (gs.length) out.lines.push(T("أيقونة: " + gs[0].images.length + " مقاس", "icon: " + gs[0].images.length + " sizes"));
          const vl = RES.versionLeaf(r2);
          if (vl) {
            const vm = RES.versionModel(RES.parseVersion(vl.bytes));
            if (!vm || !vm.tables.length) { out.ok = false; out.lines.push(T("بلوك معلومات النسخة بقى غير مقروء.", "The version block no longer parses.")); }
            else out.lines.push(T("إصدار: " + vm.tables[0].strings.length + " حقل", "version: " + vm.tables[0].strings.length + " fields"));
          }
        }
      }
    }
  }
  out.lines.push(T("البايتات المتغيّرة: ", "Bytes changed: ") + changed);
  return out;
}

function renderStatus() {
  const box = $("status");
  if (!box) return;
  const v = verify();
  box.className = "re-status " + (v.ok ? "good" : "bad");
  box.innerHTML = "<b>" + (v.ok ? T("النسخة سليمة", "The copy is intact") : T("التعديل كسر الملف", "This edit broke the file")) + "</b><span>" + v.lines.join(" · ") + "</span>";
}

function download() {
  const v = verify();
  if (!v.ok) {
    flash(T("مش هينزل ملف مكسور. رجّع التعديل الأول.", "Not saving a broken file. Undo the edit first."), true);
    S.tab = "edits"; renderTabs(); renderPane();
    return;
  }
  let out = new Uint8Array(S.work);
  if (S.format === "pe" && S.checksumFix) {
    const csOff = (S.cur || S.info).peOffset + 4 + 20 + 64;
    const sum = peChecksum(out, csOff);
    out[csOff] = sum & 0xff; out[csOff + 1] = (sum >>> 8) & 0xff;
    out[csOff + 2] = (sum >>> 16) & 0xff; out[csOff + 3] = (sum >>> 24) & 0xff;
  }
  const dot = S.name.lastIndexOf(".");
  const name = (dot > 0 ? S.name.slice(0, dot) : S.name) + "-patched" + (dot > 0 ? S.name.slice(dot) : "");
  const blob = new Blob([out], { type: "application/octet-stream" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 2000);
  $("lastdl").textContent = T("اتنزّل: ", "Saved: ") + name + " · " + fmtSize(out.length) + " · sha256 " + sha256(out).slice(0, 24) + "…";
}

/* ---- disassembly ---- */

function disasmTargets() {
  const i = S.info;
  const out = [];
  if (i && i.sections) {
    i.sections.filter((s) => s.exec && s.rawSize).forEach((s) => {
      out.push({ label: s.name + "  (0x" + hex(s.va + (i.imageBase || 0), 8) + ")", offset: s.rawPtr, address: (i.imageBase || 0) + s.va, len: s.rawSize });
    });
  }
  if (i && i.entryRVA !== undefined) {
    const off = i.rvaToOffset(i.entryRVA);
    if (off > 0) out.unshift({ label: T("نقطة الدخول", "Entry point") + "  (0x" + hex(i.entry, 8) + ")", offset: off, address: i.entry, len: 512 });
  } else if (i && i.entry) {
    const off = i.rvaToOffset ? i.rvaToOffset(i.entry) : -1;
    if (off > 0) out.unshift({ label: T("نقطة الدخول", "Entry point") + "  (0x" + hex(i.entry, 8) + ")", offset: off, address: i.entry, len: 512 });
  }
  return out;
}

function renderDisasmShell() {
  const el = $("pane-disasm");
  const targets = disasmTargets();
  if (!targets.length) {
    el.innerHTML = '<p class="re-note">' + T("مفيش سكشن قابل للتنفيذ في الملف ده.", "This file has no executable section.") + "</p>";
    return;
  }
  let h = '<div class="re-disbar"><label>' + T("من", "From") + ' <select id="disat">' +
    targets.map((t, i) => '<option value="' + i + '">' + esc(t.label) + "</option>").join("") + "</select></label>" +
    '<label>' + T("عدد التعليمات", "Instructions") + ' <select id="discount"><option>40</option><option selected>80</option><option>160</option><option>400</option><option>2000</option><option value="20000">' + T("كل السكشن", "whole section") + "</option></select></label>" +
    '<button type="button" class="ink" id="disgo">' + T("فكّك", "Disassemble") + "</button>" +
    '<span class="re-count mono" id="disver"></span></div>';
  h += '<div id="disout" class="re-disout"><p class="re-note">' + T("المحرك Capstone محوّل لـ WebAssembly، بينزل أول مرة بس لما تضغط فكّك (1.7 ميجا).",
    "The engine is Capstone compiled to WebAssembly. It loads once, only when you press Disassemble (1.7 MB).") + "</p></div>";
  h += '<p class="re-note">' + T("دي تعليمات الآلة الحقيقية من ملفك، مش تمثيل. مفيش هنا إعادة بناء للكود المصدري (decompiler): ده محتاج أداة على جهازك.",
    "These are the real machine instructions from your file, not a mock. There is no decompiler here: rebuilding source needs a desktop tool.") + "</p>";
  el.innerHTML = h;
  $("disgo").addEventListener("click", runDisasm);
}

async function runDisasm() {
  const out = $("disout");
  const targets = disasmTargets();
  const t = targets[parseInt($("disat").value, 10)] || targets[0];
  const count = parseInt($("discount").value, 10);
  out.innerHTML = '<p class="re-note">' + T("بينزّل المحرك…", "Loading the engine…") + "</p>";
  try {
    const engine = await import("./re/disasm.js");
    const arch = S.format === "pe" ? (S.info.is64 ? "x64" : "x86") : (S.info.machineName === "x86-64" ? "x64" : S.info.machineName === "x86" ? "x86" : S.info.machineName === "ARM64" ? "arm64" : "x86");
    let res;
    if (count < 2000) {
      res = await engine.disassemble(S.work, {
        arch, address: t.address, offset: t.offset, count,
        length: Math.min(t.len || 4096, 65536),
      });
    } else {
      /* the wasm engine takes a bounded window of bytes per call, so a whole
         section is walked in windows and the instructions joined up */
      const CHUNK = 32768;
      const total = Math.min(t.len || 262144, 262144);
      let off = t.offset, addr = t.address, guard = 0, version = "";
      const acc = [];
      while (acc.length < count && guard++ < 64 && off - t.offset < total) {
        const len = Math.min(CHUNK, total - (off - t.offset));
        let want = Math.max(32, Math.min(count - acc.length, Math.ceil(len / 2)));
        let r = null;
        for (let attempt = 0; attempt < 6 && !r; attempt++) {
          try {
            r = await engine.disassemble(S.work, { arch, address: addr, offset: off, count: want, length: len });
          } catch (e) {
            want = Math.floor(want / 2);
            if (want < 16) break;
          }
        }
        if (!r || !r.instructions.length) break;
        version = r.version;
        r.instructions.forEach((i) => acc.push(i));
        const last = r.instructions[r.instructions.length - 1];
        const used = last.address + last.size - addr;
        if (used <= 0) break;
        off += used;
        addr += used;
      }
      res = { version, arch, instructions: acc };
    }
    $("disver").textContent = "capstone " + res.version + " · " + res.arch;
    if (!res.instructions.length) {
      out.innerHTML = '<p class="re-note bad">' + T("المحرك مرجّعش تعليمات من المكان ده.", "The engine returned no instructions there.") + "</p>";
      return;
    }
    const ROWS = 4000;
    const shown = res.instructions.slice(0, ROWS);
    let h = '<div class="re-scroll"><table class="re-tbl dis"><thead><tr><th>' + T("العنوان", "Address") + "</th><th>" + T("البايتات", "Bytes") + "</th><th>" + T("التعليمة", "Instruction") + "</th></tr></thead><tbody>";
    shown.forEach((ins) => {
      h += "<tr><td class='mono dim' dir='ltr'>0x" + hex(ins.address, 8) + "</td><td class='mono dim' dir='ltr'>" +
        Array.from(ins.bytes).map(hex2).join(" ") + "</td><td class='mono ins' dir='ltr'>" + esc(ins.mnemonic) +
        (ins.opStr ? " <span class='ops'>" + esc(ins.opStr) + "</span>" : "") + "</td></tr>";
    });
    h += "</tbody></table></div>";
    if (res.instructions.length > shown.length) {
      h += '<p class="re-note">' + T("معروض أول " + shown.length + " تعليمة من " + res.instructions.length + ". ضيّق النطاق أو اختار عدد أقل.",
        "First " + shown.length + " of " + res.instructions.length + " instructions shown. Narrow the range or pick a smaller count.") + "</p>";
    }
    out.innerHTML = h;
  } catch (err) {
    out.innerHTML = '<p class="re-note bad">' + T("المحرك مشي معطل: ", "The engine failed: ") + esc(err.message) + "</p>";
  }
}

/* ---- boot ---- */

function boot() {
  const drop = $("drop");
  const input = $("file");
  if (!drop) return;
  $("pick").addEventListener("click", () => input.click());
  input.addEventListener("change", () => takeFile(input.files[0]));
  ["dragenter", "dragover"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("hot"); }));
  ["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("hot"); }));
  drop.addEventListener("drop", (e) => { if (e.dataTransfer.files.length) takeFile(e.dataTransfer.files[0]); });
  document.querySelectorAll(".re-tab").forEach((t) => t.addEventListener("click", () => {
    S.tab = t.dataset.pane; renderTabs(); renderPane();
  }));
  $("again").addEventListener("click", () => {
    $("work").hidden = true; drop.hidden = false; input.value = ""; showDropErr("");
    S.bytes = null; S.work = null; S.info = null; S.edits = [];
  });
  new MutationObserver(() => {
    if (!S.bytes) return;
    renderFileBar(); renderTabs(); renderPane();
  }).observe(document.documentElement, { attributes: true, attributeFilter: ["lang", "dir"] });
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
  else boot();
}

/* FSØC1FØTØUH — reverse engineering desk.
   Everything runs in this tab: the file is read with FileReader, parsed here,
   edited in memory, and handed back as a download. Nothing is uploaded, nothing
   is fetched. Disassembly is Capstone compiled to WebAssembly (assets/re/),
   loaded only when you ask for it. No decompiler: this reads bytes, it does not
   rebuild source. */

/* ---------------- bytes, hashes, entropy ---------------- */

const HEX = "0123456789abcdef";
const hex2 = (b) => HEX[(b >> 4) & 15] + HEX[b & 15];
/* Full width hex, and no 32-bit cut: a 64-bit address keeps all its digits,
   which (n >>> 0) used to throw away. Width only pads, it never truncates. */
export const hex = (n, w = 2) => {
  const v = Number(n);
  if (!isFinite(v)) return "0".repeat(w);
  const s = Math.floor(Math.abs(v)).toString(16).toUpperCase();
  return (v < 0 ? "-" : "") + s.padStart(w, "0");
};

const SHA_K = new Uint32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);

export function sha256(bytes) {
  const K = SHA_K;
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
import * as APK from "./re/apk.js";
import * as ASK from "./re/ask.js";

const MACHINE = { 0x14c: "x86", 0x8664: "x86-64", 0x1c0: "ARM", 0xaa64: "ARM64", 0x200: "IA64", 0x1c4: "ARMv7" };
const SUBSYS = { 1: "NATIVE", 2: "GUI", 3: "CUI", 7: "EFI", 9: "WINCE", 10: "EFI-GUI" };
const PE_MAGIC = { 0x10b: "PE32", 0x20b: "PE32+" };

export function parsePE(bytes, totalSize) {
  const total = totalSize || bytes.length;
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
    /* a section that runs past the bytes handed in is only partly readable:
       its entropy is left for the streaming pass rather than measured on a stub */
    const partial = rawPtr + rawSize > bytes.length;
    out.sections.push({
      name: name || "(unnamed)", vsize, va, rawSize, rawPtr, characteristics: ch,
      exec: !!(ch & 0x20000000), read: !!(ch & 0x40000000), write: !!(ch & 0x80000000),
      code: !!(ch & 0x20), initialized: !!(ch & 0x40), discardable: !!(ch & 0x02000000),
      partial, entropy: partial ? null : entropy(data), bytes: data,
    });
  }
  const secEnd = out.sections.reduce((m, s) => Math.max(m, s.rawPtr + s.rawSize), out.sizeOfHeaders);
  out.overlaySize = Math.max(0, total - secEnd);
  out.overlayOffset = secEnd;
  out.total = total;
  out.prefixLen = bytes.length;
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

export function parseELF(bytes, totalSize) {
  const total = totalSize || bytes.length;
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
    const partial = s.offset + s.size > bytes.length;
    out.sections.push({
      name: name || "(unnamed)", va: s.addr, vsize: s.size, rawSize: s.size, rawPtr: s.offset,
      flags: s.flags, type: s.type,
      exec: !!(s.flags & 4), read: !!(s.flags & 2), write: !!(s.flags & 1),
      partial, entropy: partial ? null : entropy(data), bytes: data,
    });
  });
  out.sizeOfHeaders = 64;
  out.overlaySize = 0; out.overlayOffset = total;
  out.total = total;
  out.prefixLen = bytes.length;
  out.rvaToOffset = (addr) => {
    for (const s of out.sections) {
      if (addr >= s.va && addr < s.va + Math.max(s.vsize, 1)) return addr - s.va + s.rawPtr;
    }
    return -1;
  };
  return out;
}

export function parseAny(bytes, totalSize) {
  const total = totalSize || bytes.length;
  if (bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b &&
      (bytes[2] === 3 || bytes[2] === 5 || bytes[2] === 7)) return { format: "apk", info: null };
  const pe = parsePE(bytes, total);
  if (pe) return { format: "pe", info: pe };
  const elf = parseELF(bytes, total);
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

/* ---------------- incremental hashes ----------------
   The same three digests as above, but fed a slice at a time, so a file of
   any size can be hashed without ever being held whole. */

export function hashStream() {
  const K = SHA_K;
  const H = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const sblk = new Uint8Array(64);
  let sfill = 0;
  let sLen = 0;
  const w = new Uint32Array(64);
  const sCompress = (blk, o) => {
    for (let i = 0; i < 16; i++) {
      w[i] = ((blk[o + i * 4] << 24) | (blk[o + i * 4 + 1] << 16) | (blk[o + i * 4 + 2] << 8) | blk[o + i * 4 + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const a = w[i - 15], c = w[i - 2];
      const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
      const s1 = ((c >>> 17) | (c << 15)) ^ ((c >>> 19) | (c << 13)) ^ (c >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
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
  };

  let m0 = 0x67452301, m1 = 0xefcdab89, m2 = 0x98badcfe, m3 = 0x10325476;
  const mblk = new Uint8Array(64);
  let mfill = 0;
  let mLen = 0;
  const m = new Uint32Array(16);
  const mCompress = (b, o) => {
    for (let i = 0; i < 16; i++) {
      m[i] = (b[o + i * 4] | (b[o + i * 4 + 1] << 8) | (b[o + i * 4 + 2] << 16) | (b[o + i * 4 + 3] << 24)) >>> 0;
    }
    let A = m0, B = m1, C = m2, D = m3;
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
    m0 = (m0 + A) >>> 0; m1 = (m1 + B) >>> 0; m2 = (m2 + C) >>> 0; m3 = (m3 + D) >>> 0;
  };

  let crc = 0xffffffff;

  const feed = (bytes) => {
    let i = 0;
    const n = bytes.length;
    sLen += n;
    mLen += n;
    while (i < n) {
      const take = Math.min(64 - sfill, n - i);
      sblk.set(bytes.subarray(i, i + take), sfill);
      sfill += take;
      i += take;
      if (sfill === 64) { sCompress(sblk, 0); sfill = 0; }
    }
    i = 0;
    while (i < n) {
      const take = Math.min(64 - mfill, n - i);
      mblk.set(bytes.subarray(i, i + take), mfill);
      mfill += take;
      i += take;
      if (mfill === 64) { mCompress(mblk, 0); mfill = 0; }
    }
    for (let k = 0; k < n; k++) {
      let c = (crc ^ bytes[k]) & 0xff;
      for (let b = 0; b < 8; b++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      crc = (crc >>> 8) ^ c;
    }
  };

  const digest = () => {
    const bits = sLen * 8;
    const sTail = new Uint8Array(sfill < 56 ? 64 : 128);
    sTail.set(sblk.subarray(0, sfill));
    sTail[sfill] = 0x80;
    const sdv = new DataView(sTail.buffer);
    sdv.setUint32(sTail.length - 8, Math.floor(bits / 4294967296));
    sdv.setUint32(sTail.length - 4, bits >>> 0);
    for (let o = 0; o < sTail.length; o += 64) sCompress(sTail, o);
    let sha = "";
    for (let i = 0; i < 8; i++) sha += H[i].toString(16).padStart(8, "0");

    const mBits = mLen * 8;
    const mTail = new Uint8Array(mfill < 56 ? 64 : 128);
    mTail.set(mblk.subarray(0, mfill));
    mTail[mfill] = 0x80;
    const mdv = new DataView(mTail.buffer);
    mdv.setUint32(mTail.length - 8, mBits >>> 0, true);
    mdv.setUint32(mTail.length - 4, Math.floor(mBits / 4294967296), true);
    for (let o = 0; o < mTail.length; o += 64) mCompress(mTail, o);
    let md = "";
    for (const v of [m0, m1, m2, m3]) for (let i = 0; i < 4; i++) md += hex2((v >>> (i * 8)) & 0xff);

    return { sha256: sha, md5: md, crc32: (crc ^ 0xffffffff) >>> 0, size: sLen };
  };

  return { update: feed, digest };
}

/* ---------------- the desk ---------------- */

const $ = (id) => document.getElementById(id);
const L = () => (document.documentElement.lang === "en" ? "en" : "ar");
const T = (ar, en) => (L() === "en" ? en : ar);
const fmtSize = (n) => n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KB" : n < 1073741824 ? (n / 1048576).toFixed(2) + " MB" : (n / 1073741824).toFixed(2) + " GB";
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const shortHex = (arr) => (arr.length <= 12 ? arr.map(hex2).join(" ") : arr.slice(0, 12).map(hex2).join(" ") + " … +" + (arr.length - 12));

/* ---- storage ----
   A file under SMALL_LIMIT is read once and lives in memory, exactly as
   before. Anything bigger is never held whole: reads go through the File
   handle a block at a time, and edits sit in a small overlay that is laid
   over the bytes on the way out. */

const SMALL_LIMIT = 32 * 1024 * 1024;
const BLOCK = 1024 * 1024;
const CACHE_MAX = 8;
const CHUNK = 4 * 1024 * 1024;
const WINDOW_LIMIT = 48 * 1024 * 1024;

const S = {
  name: "", file: null, size: 0, small: true, stream: false,
  bytes: null, work: null, ov: [],
  format: "bin", info: null, cur: null,
  edits: [], hexPage: 0, tab: "overview", strings: [], strQuery: "", checksumFix: true,
  res: null, resPick: null, icoNew: null, msgRes: null, strNew: "", verMsg: null,
  gate: null, gateSel: null, gateRef: null, gatePrev: null, gateToken: 0, gateRunning: false,
  strToken: 0, strRunning: false, strBytes: 0, strDone: 0, strCapped: false, strErr: 0,
  entToken: 0, entRunning: false, hash: null, hashRunning: false, hashDone: 0,
  windowEnd: 0, apk: null, apkBusy: false, apkMsg: null, apkSel: null, apkPick: null,
  ask: { log: [], busy: false },
};

const cache = new Map();

function totalSize() {
  if (S.work) return S.work.length;
  if (S.bytes) return S.bytes.length;
  return S.size;
}

async function fileSlice(off, len) {
  const size = S.file.size;
  const start = Math.max(0, Math.min(off, size));
  const end = Math.max(start, Math.min(off + len, size));
  if (end <= start) return new Uint8Array(0);
  const buf = await S.file.slice(start, end).arrayBuffer();
  return new Uint8Array(buf);
}

function cacheGet(i) {
  if (!cache.has(i)) return null;
  const b = cache.get(i);
  cache.delete(i);
  cache.set(i, b);
  return b;
}

function cachePut(i, b) {
  cache.set(i, b);
  while (cache.size > CACHE_MAX) cache.delete(cache.keys().next().value);
}

async function blockAt(i) {
  const hit = cacheGet(i);
  if (hit) return hit;
  const b = await fileSlice(i * BLOCK, BLOCK);
  cachePut(i, b);
  return b;
}

function overlayApply(buf, start) {
  if (!S.ov.length || !buf.length) return buf;
  const end = start + buf.length;
  for (const e of S.ov) {
    const eEnd = e.off + e.after.length;
    if (eEnd <= start || e.off >= end) continue;
    const from = Math.max(start, e.off), to = Math.min(end, eEnd);
    buf.set(e.after.subarray(from - e.off, to - e.off), from - start);
  }
  return buf;
}

/* the current bytes at a range, edits included */
async function readAt(off, len) {
  const size = totalSize();
  const start = Math.max(0, Math.min(off, size));
  const end = Math.max(start, Math.min(off + len, size));
  if (S.work) return S.work.subarray(start, end);
  const out = new Uint8Array(end - start);
  let p = start;
  while (p < end) {
    const bi = Math.floor(p / BLOCK);
    const b = await blockAt(bi);
    const from = p - bi * BLOCK;
    const n = Math.min(end - p, b.length - from);
    if (n <= 0) break;
    out.set(b.subarray(from, from + n), p - start);
    p += n;
  }
  return overlayApply(out, start);
}

/* the bytes as the file came, edits ignored */
async function readOrig(off, len) {
  if (S.bytes) {
    const start = Math.max(0, Math.min(off, S.bytes.length));
    return S.bytes.subarray(start, Math.max(start, Math.min(off + len, S.bytes.length)));
  }
  return fileSlice(off, len);
}

async function streamRange(start, end, chunk, onChunk) {
  for (let p = start; p < end; p += chunk) {
    const buf = await readAt(p, Math.min(chunk, end - p));
    if (buf.length) await onChunk(buf, p);
  }
}

function rebuildOverlay() {
  if (S.work) return;
  S.ov = S.edits.filter((e) => e.kind !== "struct" && !e.undone && e.after)
    .map((e) => ({ off: e.offset, before: e.before, after: e.after }));
}

/* ---- busy line: one place that says what the desk is doing right now ---- */

function busyEl() {
  let el = $("busy");
  if (el) return el;
  const host = document.querySelector(".re-file");
  if (!host) return null;
  el = document.createElement("div");
  el.id = "busy";
  el.className = "re-busy";
  el.hidden = true;
  host.appendChild(el);
  return el;
}

function setBusy(label, frac, extra) {
  const el = busyEl();
  if (!el) return;
  el.hidden = false;
  const pct = frac === undefined || frac === null ? null : Math.max(0, Math.min(1, frac)) * 100;
  el.innerHTML = '<span class="re-busy__t">' + esc(label) + "</span>" +
    (pct === null ? "" : '<span class="re-bar"><i style="width:' + pct.toFixed(1) + '%"></i></span>') +
    (extra ? '<span class="re-busy__x mono" dir="ltr">' + esc(extra) + "</span>" : "");
}

function clearBusy() {
  const el = $("busy");
  if (el) { el.hidden = true; el.innerHTML = ""; }
}

function bytesChanged() {
  if (S.work) {
    if (!S.bytes) return S.edits.filter((e) => !e.undone && e.after).reduce((n, e) => n + e.after.length, 0);
    let n = 0;
    const a = S.bytes, b = S.work;
    const shared = Math.min(a.length, b.length);
    for (let i = 0; i < shared; i++) if (a[i] !== b[i]) n++;
    return n + Math.abs(a.length - b.length);
  }
  return S.ov.reduce((n, e) => n + e.after.length, 0);
}

/* ---- hashes over a file that may be too big to hold ---- */

async function hashPass() {
  const token = (S.hashToken = (S.hashToken || 0) + 1);
  const size = totalSize();
  const h = hashStream();
  S.hash = null;
  S.hashRunning = true;
  S.hashDone = 0;
  let last = 0;
  await streamRange(0, size, CHUNK, async (buf) => {
    h.update(buf);
    S.hashDone += buf.length;
    const now = Date.now();
    if (now - last > 120) {
      last = now;
      if (token === S.hashToken) setBusy(T("بحسب البصمات", "Hashing"), S.hashDone / Math.max(1, size), fmtSize(S.hashDone));
    }
  });
  if (token !== S.hashToken) return;
  S.hash = h.digest();
  S.hashRunning = false;
  renderFileBar();
  const b = $("busy");
  if (b && !S.strRunning && !S.entRunning) clearBusy();
}

function renderFileBar() {
  const size = totalSize();
  $("fname").textContent = S.name;
  const mode = S.stream && !S.work ? T("قراءة بالسلايس", "read in slices") : T("كامل في الذاكرة", "fully in memory");
  $("fmeta").textContent = fmtSize(size) + " · " + size.toLocaleString() + " " + T("بايت", "bytes") + " · " +
    (S.format === "pe" ? S.info.kind + " · " + S.info.machineName
      : S.format === "elf" ? S.info.kind + " · " + S.info.machineName
      : S.format === "apk" ? "APK · ZIP" : T("ملف خام", "raw file")) +
    " · " + mode;
  const h = S.hash;
  $("fsha").textContent = h ? h.sha256 : (S.hashRunning ? T("بيتحسب…", "hashing…") : "—");
  $("fmd5").textContent = h ? h.md5 : (S.hashRunning ? T("بيتحسب…", "hashing…") : "—");
  $("fcrc").textContent = h ? hex(h.crc32, 8) : (S.hashRunning ? T("بيتحسب…", "hashing…") : "—");
}

/* ---- reading a file: header first, then only what a view needs ---- */

const u16at = (b, o, le = true) => (o + 2 <= b.length ? (b[o] | (b[o + 1] << 8)) : 0);
const u32at = (b, o, le = true) => (o + 4 <= b.length ? (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0 : 0);

function secSpan(info, rva) {
  if (!info || !info.sections) return null;
  for (const s of info.sections) {
    const span = Math.max(s.vsize, s.rawSize);
    if (rva >= s.va && rva < s.va + span) return s;
  }
  return null;
}

/* how much of the file the header parse needs: the tables and the sections
   the directories live in, never the code */
async function loadImage() {
  const size = totalSize();
  if (S.format === "apk") {
    S.info = null; S.cur = null; S.windowEnd = Math.min(size, 4096);
    return;
  }
  if (S.format === "pe") {
    const head = await readAt(0, Math.min(size, 4096));
    const peOff = u32at(head, 0x3c);
    const hdr = await readAt(0, Math.min(size, peOff + 24));
    const coff = peOff + 4;
    const numSections = u16at(hdr, coff + 2);
    const optSize = u16at(hdr, coff + 16);
    const headerEnd = Math.min(size, peOff + 24 + optSize + 40 * numSections);
    let probe = parsePE(await readAt(0, headerEnd), size);
    if (!probe) { S.info = null; S.cur = null; return; }
    let need = headerEnd;
    for (const d of probe.dirs) {
      if (!d.rva || !d.size) continue;
      const s = secSpan(probe, d.rva);
      if (s) need = Math.max(need, s.rawPtr + s.rawSize);
    }
    for (const s of probe.sections) {
      if (/^\.(rdata|idata|edata|rsrc)/i.test(s.name)) need = Math.max(need, s.rawPtr + s.rawSize);
    }
    need = Math.min(need, size, WINDOW_LIMIT);
    S.windowEnd = need;
    const prefix = need >= headerEnd ? await readAt(0, need) : await readAt(0, headerEnd);
    const parsed = parsePE(prefix, size);
    S.info = parsed; S.cur = parsed;
    if (parsed) {
      parsed.windowEnd = prefix.length;
      parsed.truncated = probe.dirs.some((d) => {
        if (!d.rva || !d.size) return false;
        const s = secSpan(probe, d.rva);
        return s ? s.rawPtr + s.rawSize > prefix.length : false;
      });
    }
    return;
  }
  if (S.format === "elf") {
    const head = await readAt(0, Math.min(size, 64));
    const is64 = head[4] === 2, le = head[5] !== 2;
    const shoff = is64 ? Number(readU64(head, 40, le)) : u32at(head, 32);
    const shentsize = u16at(head, is64 ? 58 : 46);
    const shnum = u16at(head, is64 ? 60 : 48);
    const shstrndx = u16at(head, is64 ? 62 : 50);
    let need = Math.min(size, shoff + shentsize * shnum);
    const sh = await readAt(shoff, Math.min(need - shoff, shentsize * Math.max(1, shnum)));
    const off = (i) => (is64 ? Number(readU64(sh, i * shentsize + 24, le)) : u32at(sh, i * shentsize + 16));
    const len = (i) => (is64 ? Number(readU64(sh, i * shentsize + 32, le)) : u32at(sh, i * shentsize + 20));
    if (shstrndx < shnum) need = Math.max(need, off(shstrndx) + len(shstrndx));
    need = Math.min(need, size, WINDOW_LIMIT);
    S.windowEnd = need;
    const prefix = await readAt(0, need);
    const parsed = parseELF(prefix, size);
    S.info = parsed; S.cur = parsed;
    if (parsed) { parsed.windowEnd = prefix.length; parsed.truncated = parsed.sections.some((s) => s.partial); }
    return;
  }
  S.info = null; S.cur = null;
}

function readU64(b, o, le) {
  let v = 0n;
  for (let i = 0; i < 8; i++) {
    const byte = b[o + (le ? i : 7 - i)] || 0;
    v |= BigInt(byte) << BigInt(8 * i);
  }
  return v;
}

/* entropy for the sections the header window did not cover, streamed */
async function entropyPass() {
  const info = S.cur || S.info;
  if (!info || !info.sections) return;
  const todo = info.sections.filter((s) => s.entropy === null || s.entropy === undefined);
  if (!todo.length) return;
  const token = (S.entToken = (S.entToken || 0) + 1);
  S.entRunning = true;
  const total = todo.reduce((n, s) => n + Math.min(s.rawSize, Math.max(0, totalSize() - s.rawPtr)), 0);
  let done = 0;
  for (const s of todo) {
    const end = Math.min(s.rawPtr + s.rawSize, totalSize());
    const freq = new Uint32Array(256);
    let n = 0;
    await streamRange(s.rawPtr, end, CHUNK, async (buf) => {
      for (let i = 0; i < buf.length; i++) freq[buf[i]]++;
      n += buf.length;
      done += buf.length;
      if (token === S.entToken) setBusy(T("بحسب الإنتروبي", "Measuring entropy"), done / Math.max(1, total), fmtSize(done));
    });
    if (token !== S.entToken) { S.entRunning = false; return; }
    if (n) {
      let e = 0;
      for (let i = 0; i < 256; i++) {
        if (!freq[i]) continue;
        const p = freq[i] / n;
        e -= p * Math.log2(p);
      }
      s.entropy = e;
    }
  }
  S.entRunning = false;
  if (S.tab === "sections" || S.tab === "overview") renderPane();
  if (!S.hashRunning && !S.strRunning) clearBusy();
}

/* ---- strings, streamed ---- */

function chunkToString(run) {
  let out = "";
  for (let i = 0; i < run.length; i += 4096) out += String.fromCharCode.apply(null, run.slice(i, i + 4096));
  return out;
}

const LATIN1 = typeof TextDecoder !== "undefined" ? new TextDecoder("latin1") : null;
function runText(buf, start, end) {
  if (LATIN1) return LATIN1.decode(buf.subarray(start, end));
  let out = "";
  for (let i = start; i < end; i += 4096) out += String.fromCharCode.apply(null, buf.slice(i, Math.min(end, i + 4096)));
  return out;
}

function scanStrings(buf, base, opts = {}) {
  const min = opts.min || 5;
  const out = [];
  let start = -1;
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    if (b >= 0x20 && b < 0x7f) { if (start < 0) start = i; continue; }
    if (start >= 0) {
      if (i - start >= min) {
        const txt = runText(buf, start, i);
        if (/[A-Za-z0-9]/.test(txt)) out.push({ offset: base + start, kind: "ascii", text: txt });
      }
      start = -1;
    }
  }
  if (start >= 0 && buf.length - start >= min) {
    const txt = runText(buf, start, buf.length);
    if (/[A-Za-z0-9]/.test(txt)) out.push({ offset: base + start, kind: "ascii", text: txt });
  }
  /* UTF-16LE: printable ASCII characters with a zero high byte */
  start = -1;
  for (let i = 0; i + 1 < buf.length; i += 2) {
    const lo = buf[i], hi = buf[i + 1];
    if (hi === 0 && lo >= 0x20 && lo < 0x7f) { if (start < 0) start = i; continue; }
    if (start >= 0) {
      if ((i - start) / 2 >= 4) {
        let txt = "";
        for (let k = start; k < i; k += 2) txt += String.fromCharCode(buf[k]);
        if (/[A-Za-z0-9]/.test(txt)) out.push({ offset: base + start, kind: "utf16", text: txt });
      }
      start = -1;
    }
  }
  if (start >= 0 && (buf.length - start) / 2 >= 4) {
    let txt = "";
    for (let k = start; k + 1 < buf.length; k += 2) txt += String.fromCharCode(buf[k]);
    if (/[A-Za-z0-9]/.test(txt)) out.push({ offset: base + start, kind: "utf16", text: txt });
  }
  return out;
}

const STRING_LIMIT = 20000;

async function stringsPass() {
  const token = (S.strToken = (S.strToken || 0) + 1);
  const size = totalSize();
  const out = [];
  const gate = [];
  let carry = new Uint8Array(0), carryBase = 0;
  S.strRunning = true;
  S.strings = out;
  S.gateStrings = gate;
  S.strCapped = false;
  S.strBytes = 0;
  let last = 0;
  await streamRange(0, size, CHUNK, async (buf, p) => {
    let joined = buf, base = p;
    if (carry.length) {
      joined = new Uint8Array(carry.length + buf.length);
      joined.set(carry, 0);
      joined.set(buf, carry.length);
      base = carryBase;
    }
    for (const f of scanStrings(joined, base)) {
      if (p > 0 && f.offset < p) continue;
      /* the display list stops at the cap; the licensing words keep being
         collected to the end of the file, so the gate view sees every one */
      const low = f.text.toLowerCase();
      if (gate.length < 5000 && GATE_WORDS.some((w) => low.indexOf(w) >= 0)) gate.push(f);
      if (out.length >= STRING_LIMIT) { S.strCapped = true; continue; }
      out.push(f);
    }
    const keep = Math.min(64, joined.length) & ~1;
    carry = joined.slice(joined.length - keep);
    carryBase = base + joined.length - keep;
    S.strBytes = p + buf.length;
    const now = Date.now();
    if (now - last > 120) {
      last = now;
      if (token === S.strToken) setBusy(T("بيمسح النصوص", "Sweeping strings"), S.strBytes / Math.max(1, size), fmtSize(S.strBytes) + " · " + out.length.toLocaleString());
    }
    return true;
  });
  if (token !== S.strToken) return;
  out.sort((a, b) => a.offset - b.offset);
  S.strRunning = false;
  if (S.tab === "strings" || S.tab === "gate" || S.tab === "overview") renderPane();
  if (!S.hashRunning && !S.entRunning) clearBusy();
}

/* ---- open a file ---- */

function showDropErr(msg) {
  const el = $("dropErr");
  const drop = $("drop");
  if (!el) return;
  if (!msg) { el.hidden = true; el.textContent = ""; if (drop) drop.classList.remove("bad"); return; }
  el.textContent = msg;
  el.hidden = false;
  if (drop) drop.classList.add("bad");
}

async function takeFile(file) {
  if (!file) return;
  showDropErr("");
  cache.clear();
  S.file = file;
  S.size = file.size;
  S.name = file.name;
  S.small = file.size <= SMALL_LIMIT;
  S.stream = !S.small;
  S.bytes = null; S.work = null; S.ov = [];
  S.edits = []; S.hexPage = 0; S.strQuery = ""; S.strNew = "";
  S.strings = []; S.strCapped = false; S.strBytes = 0;
  S.res = null; S.resPick = null; S.icoNew = null; S.msgRes = null; S.verMsg = null;
  S.gate = null; S.gateSel = null; S.gateRef = null; S.gatePrev = null;
  S.hash = null; S.hashToken = (S.hashToken || 0) + 1;
  S.strToken = (S.strToken || 0) + 1;
  S.entToken = (S.entToken || 0) + 1;
  S.apk = null; S.apkMsg = null; S.apkSel = null; S.apkPick = null;
  S.apkPending = [];
  S.ask = { log: [], busy: false };
  S.tab = "overview";
  $("drop").hidden = true;
  $("work").hidden = false;
  setBusy(T("بيفتح الملف", "Opening the file"), 0.02, fmtSize(file.size));
  await new Promise((r) => setTimeout(r, 0));
  try {
    if (S.small) {
      S.bytes = new Uint8Array(await file.arrayBuffer());
      S.work = new Uint8Array(S.bytes);
    }
    const head = await readAt(0, Math.min(totalSize(), 4096));
    S.format = parseAny(head, totalSize()).format;
    await loadImage();
    if (S.format === "pe" || S.format === "elf") {
      S.res = null;
    }
    renderFileBar();
    renderTabs();
    await renderPane();
    $("work").scrollIntoView({ behavior: "smooth", block: "start" });
    if (S.format === "apk") { await loadApk(); }
    else {
      /* the strings come first: the gate view needs them, and the hashes can
         follow without holding anything up */
      stringsPass().then(() => hashPass()).catch(() => {});
      entropyPass().catch(() => {});
    }
  } catch (err) {
    showDropErr(T("مش قادر أقرا الملف: ", "Could not read that file: ") + (err && err.message ? err.message : String(err)));
    clearBusy();
  }
}

function renderTabs() {
  document.querySelectorAll(".re-tab").forEach((t) => {
    const on = t.dataset.pane === S.tab;
    t.setAttribute("aria-selected", on ? "true" : "false");
    t.classList.toggle("on", on);
  });
  document.querySelectorAll(".re-pane").forEach((p) => { p.hidden = p.dataset.pane !== S.tab; });
}

async function renderPane() {
  const p = S.tab;
  if (p === "overview") return renderOverview();
  if (p === "resources") return renderResources();
  if (p === "gate") return renderGate();
  if (p === "sections") return renderSections();
  if (p === "imports") return renderImports();
  if (p === "disasm") return renderDisasmShell();
  if (p === "strings") return renderStrings();
  if (p === "hex") return renderHex();
  if (p === "edits") return renderEdits();
  if (p === "apk") return renderApk();
  if (p === "ask") return renderAsk();
}

function kv(k, v, mono) {
  return '<div class="re-kv"><span>' + esc(k) + '</span><b' + (mono === false ? "" : ' class="mono"') + ">" + v + "</b></div>";
}

async function renderOverview() {
  const el = $("pane-overview");
  const i = S.info;
  const rows = [];
  const size = totalSize();
  rows.push(kv(T("الحجم", "Size"), fmtSize(size) + " · " + size.toLocaleString() + " " + T("بايت", "bytes")));
  if (S.stream && !S.work) {
    rows.push(kv(T("طريقة القراءة", "How it is read"),
      T("بالسلايس من الملف: الترويسة والجداول بس، والباقي بيتقرا وقت ما تحتاجه. الملف كله مش في الذاكرة.",
        "In slices from the file: the header and tables only, the rest is read when a view needs it. The whole file is never in memory.")));
  }
  if (S.format === "pe") {
    const date = new Date(i.timeDate * 1000);
    rows.push(kv(T("الصيغة", "Format"), i.kind + " · " + i.machineName));
    rows.push(kv(T("نقطة الدخول", "Entry point"), "0x" + hex(i.entry, 8)));
    rows.push(kv("Image base", "0x" + hex(i.imageBase, 8)));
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
    rows.push(kv(T("نقطة الدخول", "Entry point"), "0x" + hex(i.entry, 8)));
    rows.push(kv(T("السكاشن", "Sections"), String(i.sections.length)));
    rows.push(kv(T("برامج التحميل", "Program headers"), String(i.phnum)));
  } else if (S.format === "apk") {
    const a = S.apk;
    rows.push(kv(T("الصيغة", "Format"), "Android APK · ZIP"));
    rows.push(kv(T("المدخلات", "Entries"), a ? String(a.entries.length) : T("بيتقري…", "reading…")));
    if (a && a.manifest) {
      rows.push(kv("Package", esc(a.manifest.package || "—")));
      rows.push(kv(T("اسم التطبيق", "App label"), esc(a.manifest.label || "—")));
      rows.push(kv("Version", esc((a.manifest.versionName || "—") + " (" + (a.manifest.versionCode || "?") + ")")));
      rows.push(kv("minSdk / targetSdk", esc((a.manifest.minSdk || "?") + " / " + (a.manifest.targetSdk || "?"))));
      rows.push(kv(T("الأذونات", "Permissions"), String(a.manifest.permissions.length)));
      rows.push(kv("classes.dex", a.dex.length ? a.dex.map((d) => d.name + " · " + d.methods.length + T(" دالة", " methods")).join(" · ") : T("مفيش", "none")));
    }
  } else {
    rows.push(kv(T("الصيغة", "Format"), T("مش PE ولا ELF ولا APK", "Not PE, ELF or APK")));
  }
  if (S.format !== "apk") {
    const ent = (i && i.sections && i.sections.length) ? i.sections.reduce((m, s) => Math.max(m, s.entropy || 0), 0) : 0;
    rows.push(kv(T("أعلى إنتروبي في سكشن", "Highest section entropy"), ent ? ent.toFixed(3) + " / 8" : T("بيتحسب…", "measuring…")));
    rows.push(kv(T("النصوص", "Strings"), S.strRunning ? T("بيمسح… " + S.strBytes.toLocaleString(), "sweeping… " + S.strBytes.toLocaleString()) : String(S.strings.length) + (S.strCapped ? "+" : "")));
  }
  const cov = [
    [T("بيتقرا", "Read"), T("الترويسة والسكاشن والاستيراد والتصدير والموارد والنصوص وكل بايت في الملف — بالسلايس، مش كله في الذاكرة.",
      "The header, sections, imports, exports, resources, strings and every byte in the file - in slices, not all in memory.")],
    [T("بيتعدّل", "Editable"), T("أي بايت في الهيكس، أي نص بنفس طوله أو أقصر، وأي مورد على الملفات اللي بتتحمل كاملة، وأي فرع في الكود.",
      "Any byte in the hex view, any string at equal or shorter length, any resource on files small enough to hold whole, and any branch in the code.")],
    [T("مش في الملف", "Not in the file"), T("الكود المصدري والسلوك وقت التشغيل. مفيش فك تجميع لسورس، والبرنامج مش بيتشغّل هنا — بس بيتقرا ويتظبط ويتأكد إنه سليم قبل ما ينزل.",
      "Source code and runtime behaviour. There is no decompilation back to source and the program does not run here - it is read, changed, and checked before it downloads.")],
  ];
  const covH = '<div class="re-cov">' + cov.map(([k, v]) => '<div class="re-covr"><span>' + esc(k) + "</span><p>" + esc(v) + "</p></div>").join("") + "</div>";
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

async function renderSections() {
  const el = $("pane-sections");
  const i = S.info;
  if (S.format === "apk") {
    el.innerHTML = '<p class="re-note">' + T("ملف APK مالوش سكاشن PE. بص على تاب APK تشوف محتويات الأرشيف.",
      "An APK has no PE sections. The APK tab lists what is inside the archive.") + "</p>";
    return;
  }
  if (!i || !i.sections || !i.sections.length) {
    el.innerHTML = '<p class="re-note">' + T("مفيش جدول سكاشن في الملف ده.", "This file has no section table.") + "</p>";
    return;
  }
  let h = '<div class="re-scroll"><table class="re-tbl"><thead><tr>' +
    "<th>" + T("الاسم", "Name") + "</th><th>VA</th><th>" + T("الحجم", "V.Size") + "</th><th>Raw</th><th>" +
    T("الإنتروبي", "Entropy") + "</th><th></th></tr></thead><tbody>";
  i.sections.forEach((s) => {
    const ent = s.entropy === null || s.entropy === undefined
      ? '<span class="dim">' + (S.entRunning ? T("بيتحسب…", "measuring…") : "—") + "</span>"
      : s.entropy.toFixed(2) + bar(s.entropy);
    h += "<tr class='re-secrow' data-off='" + s.rawPtr + "'><td class='nm'>" + esc(s.name) +
      ' <i class="re-tag">' + esc(secKind(s)) + "</i></td><td class='mono' dir='ltr'>0x" + hex(s.va, 8) + "</td><td class='mono'>" + fmtSize(s.vsize) +
      "</td><td class='mono' dir='ltr'>0x" + hex(s.rawPtr, 6) + "</td><td class='mono' dir='ltr'>" + ent + "</td><td class='fl'>" + flags(s) + "</td></tr>";
  });
  h += "</tbody></table></div>";
  h += '<p class="re-note">' + T("الإنتروبي قرب 8 معناه بيانات مضغوطة أو مشفّرة. X تنفيذ، W كتابة، R قراءة. اضغط على أي سكشن يوديك لأول بايت فيه في الهيكس.",
    "Entropy near 8 means packed or encrypted data. X is execute, W write, R read. Click a section to jump to its first byte in the hex tab.") + "</p>";
  el.innerHTML = h;
  el.querySelectorAll(".re-secrow").forEach((r) => r.addEventListener("click", () => gotoHex(parseInt(r.dataset.off, 10))));
}

async function renderImports() {
  const el = $("pane-imports");
  const i = S.info;
  if (S.format === "apk") {
    el.innerHTML = '<p class="re-note">' + T("الاستيراد هنا في ملف APK معناه مكتبات .so جوه الأرشيف. التاب ده لملفات PE.",
      "For an APK the imports are the .so libraries inside the archive. This tab is for PE files.") + "</p>";
    return;
  }
  if (S.format !== "pe") {
    el.innerHTML = '<p class="re-note">' + T("جدول الاستيراد بيتقرا في ملفات PE (exe و dll).", "The import table is read from PE files (exe and dll).") + "</p>";
    return;
  }
  if (i.truncated && !i.imports.length) {
    el.innerHTML = '<p class="re-note bad">' + T("جدول الاستيراد بعيد في الملف، بره النافذة اللي اتقرت (" + fmtSize(i.windowEnd || 0) + "). مش هعرض جدول ناقص.",
      "The import table sits beyond the window that was read (" + fmtSize(i.windowEnd || 0) + "). Not showing a half table.") + "</p>";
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
    '<span class="re-count">' + list.length.toLocaleString() + " / " + S.strings.length.toLocaleString() + (S.strCapped ? "+" : "") +
    " · UTF-16 " + list.filter((x) => x.kind === "utf16").length.toLocaleString() + "</span></div>";
  if (S.strRunning) {
    const pct = S.strBytes / Math.max(1, totalSize());
    h += '<p class="re-note" id="strmsg">' + T("بيمسح الملف دلوقتي: ", "Sweeping now: ") + fmtSize(S.strBytes) + " / " + fmtSize(totalSize()) +
      " · " + S.strings.length.toLocaleString() + " " + T("نص", "strings") + ' <span class="re-bar"><i style="width:' + (pct * 100).toFixed(1) + '%"></i></span></p>';
  } else {
    h += '<p class="re-note" id="strmsg"></p>';
  }
  if (S.strCapped) {
    h += '<p class="re-note bad">' + T("وقف عند " + STRING_LIMIT.toLocaleString() + " نص. ده حد العرض، مش حد الملف: ضيّق البحث بالكلمة اللي بتدور عليها.",
      "Stopped at " + STRING_LIMIT.toLocaleString() + " strings. That is a display cap, not a file limit: narrow the search to the word you want.") + "</p>";
  }
  const room = q && list.length ? list.reduce((m, x) => Math.min(m, x.text.length), 99999) : 0;
  h += '<div class="re-repl"><label>' + T("النص الجديد", "Replace with") + ' <input id="strnew" class="mono" dir="ltr" value="' +
    esc(S.strNew) + '" maxlength="200"></label>' +
    '<button type="button" class="ink" id="strall"' + (q && list.length ? "" : " disabled") + ">" +
    T("استبدل الكل (" + Math.min(list.length, 400) + ")", "Replace all (" + Math.min(list.length, 400) + ")") + "</button>" +
    '<span class="re-count mono">' + (q && list.length ? T("أقصى طول " + room + " حرف", "max " + room + " chars") : T("دوّر الأول", "search first")) + "</span></div>";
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
    b.addEventListener("click", () => gotoHex(parseInt(b.dataset.off, 10)));
  });
}

function offOfAddr(addr) {
  const i = S.cur || S.info;
  if (!i || !i.rvaToOffset) return -1;
  return i.rvaToOffset(addr - (i.imageBase || 0));
}

function sectionAt(off) {
  const i = S.cur || S.info;
  if (!i || !i.sections) return null;
  return i.sections.find((s) => off >= s.rawPtr && off < s.rawPtr + s.rawSize) || null;
}

const PAGE = 256;

function gotoHex(off) {
  if (off === undefined || off === null || off < 0) return;
  S.hexPage = Math.floor(off / PAGE);
  S.tab = "hex";
  renderTabs();
  renderPane().then(() => {
    const row = document.querySelector('[data-hoff="' + off + '"]');
    if (row) { row.classList.add("hit"); row.scrollIntoView({ block: "center" }); }
  });
}

async function renderHex() {
  const el = $("pane-hex");
  const total = totalSize();
  const pages = Math.max(1, Math.ceil(total / PAGE));
  if (S.hexPage >= pages) S.hexPage = pages - 1;
  if (S.hexPage < 0) S.hexPage = 0;
  const start = S.hexPage * PAGE;
  const end = Math.min(start + PAGE, total);
  const page = await readAt(start, PAGE);
  const orig = await readOrig(start, PAGE);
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
      const v = page[o - start];
      const changed = v !== orig[o - start];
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
  h += '<p class="re-note" id="ehint">' + T("اضغط على أي بايت يتحدد، أو اكتب الموقع بنفسك. التعديل بيتم على نسخة، ملفك الأصلي ما بيتلمسش.",
    "Click any byte to select it, or type the offset. Edits happen on a copy; your original file is never touched.") + "</p>";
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

function flash(msg, bad) {
  ["strmsg", "ehint", "resmsg"].forEach((id) => {
    const h = $(id);
    if (!h) return;
    h.textContent = msg;
    h.classList.toggle("bad", !!bad);
  });
}

/* one byte range change, whichever mode the file is in */
function writeBytes(off, after, before) {
  if (S.work) {
    for (let i = 0; i < after.length; i++) S.work[off + i] = after[i];
  } else {
    S.ov.push({ off, before: before.slice(), after: after.slice() });
  }
}

async function applyEdit() {
  const offRaw = $("eoff").value.trim().replace(/^0x/i, "");
  const off = parseInt(offRaw, 16);
  const raw = $("ebytes").value.trim();
  const clean = raw.replace(/[^0-9a-fA-F]/g, "");
  if (isNaN(off) || off < 0 || off >= totalSize()) { flash(T("الموقع مش جوه الملف.", "That offset is outside the file."), true); return; }
  if (!clean.length || clean.length % 2) { flash(T("اكتب بايتات هيكس، كل بايت رقمين.", "Type hex bytes, two digits each."), true); return; }
  const vals = [];
  for (let i = 0; i < clean.length; i += 2) vals.push(parseInt(clean.substr(i, 2), 16));
  if (off + vals.length > totalSize()) { flash(T("التعديل بيعدّي آخر الملف.", "That edit runs past the end of the file."), true); return; }
  const before = Array.from(await readAt(off, vals.length));
  writeBytes(off, Uint8Array.from(vals), Uint8Array.from(before));
  S.edits.push({ offset: off, before, after: vals.slice(), at: Date.now(), undone: false });
  $("ebytes").value = "";
  await renderHex();
  await renderStatus();
  flash(T("اتطبّق على النسخة.", "Applied to the copy."), false);
}

async function revertAll() {
  if (S.work && !S.bytes) {
    S.work = null;
    S.ov = [];
  } else if (S.work) {
    S.work = new Uint8Array(S.bytes);
  }
  S.edits = [];
  rebuildOverlay();
  await renderHex();
  await renderStatus();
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

/* resources are read from the window that holds the resource section, never
   from the whole file; rebuilding one needs the file in memory, and says so */
async function ensureRes() {
  if (S.resLoaded) return S.res;
  const info = S.cur || S.info;
  if (!info || !info.dirs) { S.res = null; S.resLoaded = true; return null; }
  const buf = S.work ? S.work : await readAt(0, S.windowEnd || Math.min(totalSize(), WINDOW_LIMIT));
  S.res = RES.parseResources(buf, info);
  S.resLoaded = true;
  return S.res;
}

async function materialize() {
  if (S.work) return;
  const size = totalSize();
  const out = new Uint8Array(size);
  let p = 0;
  while (p < size) {
    const n = Math.min(CHUNK, size - p);
    setBusy(T("بحمّل الملف كامل عشان أعيد بناء الموارد", "Loading the whole file to rebuild the resources"), p / Math.max(1, size), fmtSize(p));
    out.set(await readAt(p, n), p);
    p += n;
    await new Promise((r) => setTimeout(r, 0));
  }
  S.work = out;
  S.ov = [];
  clearBusy();
}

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
async function commitStructural(label, detail, out) {
  const before = S.work;
  S.edits.push({
    kind: "struct", label, detail, at: Date.now(), undone: false,
    beforeSize: before.length, afterSize: out.bytes.length, snapshot: before,
    mode: out.mode,
  });
  S.work = out.bytes;
  await refreshDerived(true);
  S.icoNew = null;
  S.msgRes = { bad: false, text: detail };
  renderTabs();
  await renderPane();
}

function resOutError(out) {
  const fn = RES_ERR[out.error] || RES_ERR.nosection;
  return fn();
}

async function renderResources() {
  const el = $("pane-resources");
  if (S.format === "apk") {
    el.innerHTML = '<p class="re-note">' + T("موارد APK في تاب APK (الأرشيف، المانيفست، والـ resources.arsc). التاب ده لملفات PE.",
      "APK resources live in the APK tab (the archive, the manifest and resources.arsc). This tab is for PE files.") + "</p>";
    return;
  }
  if (S.format !== "pe") {
    el.innerHTML = '<p class="re-note">' + T(
      "الموارد (الأيقونة، معلومات النسخة، المانيفست) بتتقرا من ملفات PE: exe و dll. الملف ده مش PE، فمالوش موارد — بس السكاشن والنصوص والهيكس كلهم موجودين ومتاحين.",
      "Resources (icon, version info, manifest) come from PE files: exe and dll. This file is not a PE, so it has none - its sections, strings and bytes are all still here."
    ) + "</p>";
    return;
  }
  el.innerHTML = '<p class="re-note">' + T("بقرا دليل الموارد…", "Reading the resource directory…") + "</p>";
  const res = await ensureRes();
  if (!res) {
    el.innerHTML = '<p class="re-note">' + T(
      "الملف ده مفيش فيه دليل موارد: مفيش أيقونة ولا معلومات نسخة ولا مانيفست. تقدر تفتح السكاشن والنصوص والهيكس زي العادة.",
      "This file has no resource directory: no icon, no version info, no manifest. Its sections, strings and hex are still all here."
    ) + "</p>";
    return;
  }

  const groups = RES.iconGroups(res);
  const leaves = RES.leavesOf(res);
  if (!S.resPick && groups.length) S.resPick = groups[0].id;
  let h = "";
  if (S.stream && !S.work) {
    h += '<p class="re-note">' + T("الملف ده بيتقرا بالسلايس. عرض الموارد شغال زي ما هو؛ إعادة بناء الموارد (استبدال أيقونة أو مورد أكبر من مساحته) بتحمّل الملف كامل في الذاكرة مرة واحدة.",
      "This file is read in slices. Reading resources works as it is; rebuilding them (a bigger icon or a bigger resource) loads the whole file into memory once.") + "</p>";
  }

  if (S.msgRes) {
    h += '<div class="re-status ' + (S.msgRes.bad ? "bad" : "good") + '"><b>' +
      (S.msgRes.bad ? T("مش هيحصل", "Not done") : T("اتعمل", "Done")) + "</b><span>" + esc(S.msgRes.text) + "</span></div>";
  }

  h += '<div class="re-grid">' +
    kv(T("عناصر الموارد", "Resources"), String(res.count)) +
    kv(T("الأنواع", "Types"), String(res.types.length)) +
    kv("RVA", "0x" + hex(res.dirRVA, 8)) +
    kv(T("حجم الشجرة", "Tree size"), fmtSize(res.dirSize)) +
    "</div>";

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

  const vl = RES.versionLeaf(res);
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
    f.arrayBuffer().then((ab) => {
      const ico = RES.parseIco(new Uint8Array(ab));
      if (!ico) { S.msgRes = { bad: true, text: T("الملف ده مش .ico سليم.", "That file is not a valid .ico.") }; renderResources(); return; }
      S.icoNew = { name: f.name, images: ico.images };
      S.msgRes = null;
      renderResources();
    });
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
    saveBlob(new Blob([l.bytes], { type: "application/octet-stream" }), name);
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
    f.arrayBuffer().then((ab) => replaceLeaf(S.leafIdx, new Uint8Array(ab), f.name));
  });
}

function saveBlob(blob, name) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 2000);
}

async function applyIcon() {
  if (!S.icoNew || !S.icoNew.images.length) return;
  await materialize();
  const parsed = parseAny(S.work, S.work.length);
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
  await commitStructural(
    T("استبدال الأيقونة", "Icon replaced"),
    T("أيقونة " + assigned.length + " مقاس دخلت مكان أيقونة ID " + g.id + " · " +
      (out.mode === "inplace" ? "في نفس المساحة" : "سكشن موارد جديد") + " · الملف " + fmtSize(out.bytes.length),
      "Icon set of " + assigned.length + " sizes replaced group ID " + g.id + " · " +
      (out.mode === "inplace" ? "in place" : "new resource section") + " · file " + fmtSize(out.bytes.length)),
    out
  );
}

async function applyVersion() {
  await materialize();
  const parsed = parseAny(S.work, S.work.length);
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
  await commitStructural(
    T("معلومات النسخة", "Version info changed"),
    T(changed + " حقل اتغيّر · البلوك " + fmtSize(vl.bytes.length) + " · " +
      (out.mode === "inplace" ? "في نفس المساحة" : "سكشن موارد جديد") + " · الملف " + fmtSize(out.bytes.length),
      changed + " fields changed · block " + fmtSize(vl.bytes.length) + " · " +
      (out.mode === "inplace" ? "in place" : "new resource section") + " · file " + fmtSize(out.bytes.length)),
    out
  );
}

async function replaceLeaf(idx, newBytes, fileName) {
  await materialize();
  const parsed = parseAny(S.work, S.work.length);
  const res = RES.parseResources(S.work, parsed.info);
  if (!res) return;
  const leaves = RES.leavesOf(res);
  const l = leaves[idx];
  if (!l) return;
  const oldSize = l.bytes.length;
  l.bytes = newBytes;
  const out = RES.writeResources(S.work, parsed.info, leaves);
  if (out.error) { S.msgRes = { bad: true, text: resOutError(out) }; renderResources(); return; }
  await commitStructural(
    T("استبدال مورد: " + RES.typeName(l.path[0]), "Resource replaced: " + RES.typeName(l.path[0])),
    T(esc(fileName) + " دخل مكان " + RES.typeName(l.path[0]) + " / " + l.path[1] + " · " + fmtSize(oldSize) + " → " + fmtSize(newBytes.length) +
      " · " + (out.mode === "inplace" ? "في نفس المساحة" : "سكشن موارد جديد"),
      esc(fileName) + " replaced " + RES.typeName(l.path[0]) + " / " + l.path[1] + " · " + fmtSize(oldSize) + " -> " + fmtSize(newBytes.length) +
      " · " + (out.mode === "inplace" ? "in place" : "new resource section")),
    out
  );
}

/* ---- strings: search and replace ---- */

async function applyStringReplace(offsets, text) {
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
      "مش هينفع: النص الجديد " + text.length + " حرف، وأقصر نص في الاختيار " + room + " حرف. البرنامج بيقرا النص من عنوان ثابت، فمينفعش يطول. اختار نص أقصر أو بنفس الطول.",
      "Not possible: the replacement is " + text.length + " characters and the shortest match is " + room + ". The program reads that text from a fixed address, so it cannot grow. Use a shorter or equal-length replacement."
    ), true);
    return;
  }
  for (const t of targets) {
    const span = t.text.length * width(t);
    const before = Array.from(await readAt(t.offset, span));
    const encBytes = enc(t);
    const after = encBytes.concat(new Array(span - encBytes.length).fill(0));
    writeBytes(t.offset, Uint8Array.from(after), Uint8Array.from(before));
    S.edits.push({ offset: t.offset, before, after, at: Date.now(), undone: false });
  }
  await refreshDerived(true);
  renderStrings();
  await renderStatus();
}

/* re-read everything that depends on the current bytes */
async function refreshDerived(awaitStrings) {
  S.resLoaded = false;
  S.res = null;
  if (S.work) {
    const parsed = parseAny(S.work, S.work.length);
    S.format = parsed.format;
    S.cur = parsed.info;
    if (parsed.info) S.info = parsed.info;
  } else {
    await loadImage();
  }
  const pages = Math.max(1, Math.ceil(totalSize() / PAGE));
  if (S.hexPage > pages - 1) S.hexPage = pages - 1;
  S.gate = null;
  S.gateToken = (S.gateToken || 0) + 1;
  S.gatePrev = null;
  if (awaitStrings) await stringsPass();
  else stringsPass().catch(() => {});
  hashPass().catch(() => {});
  renderFileBar();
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
  const seen = new Set();
  const all = S.strings.concat(S.gateStrings || []);
  all.forEach((s) => {
    if (seen.has(s.offset)) return;
    seen.add(s.offset);
    const t = s.text.toLowerCase();
    const word = GATE_WORDS.find((w) => t.indexOf(w) >= 0);
    if (!word) return;
    out.push({ offset: s.offset, kind: s.kind, text: s.text, word, va: vaOfOffset(s.offset) });
  });
  out.sort((a, b) => a.offset - b.offset);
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

/* Walk the executable sections once, a window at a time, and keep only the
   instructions around a string reference: the memory a sweep needs does not
   grow with the file. Undecodable bytes are counted and stepped over. */
async function sweepCode(scopeBytes, onProgress) {
  const engine = await import("./re/disasm.js");
  const i = S.cur || S.info;
  if (!i || !i.sections) return { ctxs: [], insCount: 0, bytesRead: 0, skipped: 0, total: 0, hits: [] };
  const arch = S.format === "pe"
    ? (i.is64 ? "x64" : "x86")
    : (i.machineName === "x86-64" ? "x64" : i.machineName === "x86" ? "x86" : i.machineName === "ARM64" ? "arm64" : "x86");
  const base = i.imageBase || 0;
  const hits = gateHits();
  const byVa = new Map();
  hits.forEach((h, k) => { if (h.va >= 0) { if (!byVa.has(h.va)) byVa.set(h.va, []); byVa.get(h.va).push(k); } });
  const secs = i.sections.filter((s) => s.exec && s.rawSize);
  const total = secs.reduce((n, s) => n + s.rawSize, 0);
  const budget = scopeBytes && scopeBytes > 0 ? Math.min(scopeBytes, total) : total;
  const ctxs = [];
  const prev = [];
  const pending = [];
  let insCount = 0, bytesRead = 0, skipped = 0;
  let left = budget;
  const WINDOW = 32768;
  for (const s of secs) {
    if (left <= 0) break;
    const end = s.rawPtr + Math.min(s.rawSize, left);
    let off = s.rawPtr;
    while (off < end) {
      const len = Math.min(WINDOW, end - off);
      const addr = base + s.va + (off - s.rawPtr);
      const buf = await readAt(off, len);
      let r = null;
      let want = Math.max(32, Math.ceil(len / 2));
      for (let attempt = 0; attempt < 6 && !r; attempt++) {
        try {
          r = await engine.disassemble(buf, { arch, address: addr, offset: 0, count: want, length: buf.length });
        } catch (e) {
          want = Math.floor(want / 2);
          if (want < 16) break;
        }
      }
      if (!r || !r.instructions.length) {
        skipped += 1;
        off += 1;
        if (onProgress) onProgress({ bytesRead: bytesRead + (off - (end - len)), insCount, frac: (bytesRead) / Math.max(1, budget) });
        continue;
      }
      for (const x of r.instructions) {
        insCount++;
        for (const p of pending) {
          if (p.left > 0) { p.ins.push(x); p.left--; }
        }
        const t = insTargets(x);
        let matched = null;
        for (const v of t) { if (byVa.has(v)) { matched = v; break; } }
        if (matched !== null) {
          const ctx = { va: matched, ins: prev.slice(-64).concat([x]), refIdx: Math.min(prev.length, 64), refAddr: x.address, left: 96 };
          ctxs.push(ctx);
          pending.push(ctx);
        }
        prev.push(x);
        if (prev.length > 64) prev.shift();
      }
      const last = r.instructions[r.instructions.length - 1];
      const used = last.address + last.size - addr;
      if (used <= 0) { off += 1; skipped += 1; continue; }
      off += used;
      bytesRead += used;
      left -= used;
      if (onProgress) onProgress({ bytesRead, insCount, frac: bytesRead / Math.max(1, budget), skipped });
      if (left <= 0) break;
      await new Promise((r2) => setTimeout(r2, 0));
    }
  }
  for (let k = pending.length - 1; k >= 0; k--) {
    if (pending[k].left <= 0) pending.splice(k, 1);
  }
  ctxs.forEach((c) => { delete c.left; });
  return { ctxs, insCount, bytesRead, skipped, total, hits };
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

const GATE_SCOPES = [
  { bytes: 1 << 20, ar: "١ ميجا", en: "1 MB" },
  { bytes: 8 << 20, ar: "٨ ميجا", en: "8 MB" },
  { bytes: 32 << 20, ar: "٣٢ ميجا", en: "32 MB" },
  { bytes: 0, ar: "كل الكود", en: "all code" },
];

async function startGateAnalysis() {
  const token = (S.gateToken = (S.gateToken || 0) + 1);
  const scope = GATE_SCOPES[S.gateScope || 1].bytes;
  S.gateRunning = true;
  const out = await sweepCode(scope, (p) => {
    const el = $("gatestat");
    if (!el) return;
    el.innerHTML = T("بمسح الكود: ", "Sweeping the code: ") + fmtSize(p.bytesRead) +
      " · " + p.insCount.toLocaleString() + T(" تعليمة", " instructions") +
      ' <span class="re-bar"><i style="width:' + (p.frac * 100).toFixed(1) + '%"></i></span>';
  });
  S.gateRunning = false;
  if (token !== S.gateToken) return;
  S.gate = { hits: out.hits, ctxs: out.ctxs, insCount: out.insCount, bytesRead: out.bytesRead, skipped: out.skipped, total: out.total, forBytes: totalSize() };
  if (S.tab === "gate") renderGate();
}

async function renderGate() {
  const el = $("pane-gate");
  if (S.format === "bin" || S.format === "apk") {
    el.innerHTML = '<p class="re-note">' + T(S.format === "apk" ? "الكود في APK موجود في classes.dex — شوفه في تاب APK." : "الملف ده مش PE ولا ELF، فمفيش كود أقراه.",
      S.format === "apk" ? "An APK's code lives in classes.dex - see the APK tab." : "This file is neither PE nor ELF, so there is no code to read.") + "</p>";
    return;
  }
  let h = '<div class="re-cov"><div class="re-covr"><span>' + T("إيه ده", "What this is") + "</span><p>" +
    T("قراءة ثابتة للملف: بتلاقي النصوص اللي حوالين الترخيص والتجربة والتفعيل، والإشارة المباشرة لكل نص في الكود، والمقارنة والفرع اللي بياخد القرار. انت اللي بتقلب الفرع بإيدك — مفيش زرار بيفتح حاجة لوحده.",
      "A static read of the file: the strings around licensing, trials and activation, the direct code reference to each one, and the comparison plus the branch that makes the decision. You flip the branch yourself - nothing unlocks anything on its own.") +
    "</p></div></div>";

  if (S.strRunning && !S.strings.length) {
    h += '<p class="re-note">' + T("بيمسح النصوص الأول عشان ألاقي كلمات الترخيص…", "Sweeping the strings first, to find the licensing words…") + "</p>";
    el.innerHTML = h;
    return;
  }

  if (!S.gate) {
    h += '<div class="re-disbar"><label>' + T("نطاق المسح", "Sweep scope") + ' <select id="gatescope">' +
      GATE_SCOPES.map((s, k) => '<option value="' + k + '"' + ((S.gateScope || 1) === k ? " selected" : "") + ">" + esc(T(s.ar, s.en)) + "</option>").join("") +
      "</select></label>" +
      '<button type="button" class="ink" id="gatego">' + T("اقرا الكود", "Read the code") + "</button></div>";
    h += '<p class="re-note" id="gatestat">' + T("الكود بيتقرا سلايس ورا سلايس، وبيتحفظ بس اللي حوالين كل إشارة. أول مرة بياخد ثانية أو اتنين.",
      "The code is read window by window and only what surrounds each reference is kept. The first pass takes a second or two.") + "</p>";
    el.innerHTML = h;
    $("gatego").addEventListener("click", () => {
      S.gateScope = parseInt($("gatescope").value, 10);
      S.gate = null;
      startGateAnalysis().catch(() => {});
    });
    $("gatescope").addEventListener("change", () => { S.gateScope = parseInt($("gatescope").value, 10); });
    if (!S.gateRunning) startGateAnalysis().catch(() => {});
    return;
  }

  const hits = S.gate.hits;
  h += '<div class="re-grid">' + kv(T("نصوص ليها علاقة", "Matching strings"), String(hits.length)) +
    kv(T("تعليمات اتقرأت", "Instructions read"), S.gate.insCount.toLocaleString()) +
    kv(T("كود اتقرأ", "Code read"), fmtSize(S.gate.bytesRead) + (S.gate.bytesRead < S.gate.total ? T(" من " + fmtSize(S.gate.total), " of " + fmtSize(S.gate.total)) : "")) +
    kv(T("إشارات مباشرة", "Direct references"), String(S.gate.ctxs.length)) +
    kv(T("بايتات مش قابلة للفك", "Undecodable bytes"), String(S.gate.skipped || 0)) + "</div>";

  if (S.gate.bytesRead + (S.gate.skipped || 0) < S.gate.total - 4096) {
    h += '<p class="re-note">' + T("المسح وقف عند " + fmtSize(S.gate.bytesRead) + " من " + fmtSize(S.gate.total) + " كود. الإشارات اللي برّه النطاق مش موجودة هنا — وسّع النطاق لو محتاجها.",
      "The sweep covered " + fmtSize(S.gate.bytesRead) + " of " + fmtSize(S.gate.total) + " of code. References outside that are not listed - widen the scope if you need them.") + "</p>";
  }

  if (!hits.length) {
    h += '<p class="re-note">' + T("مفيش نص فيه كلمة من كلمات الترخيص. جرّب تدوّر بنفسك في تاب النصوص.",
      "No string matches the licensing words. Try your own search in the Strings tab.") + "</p>";
    el.innerHTML = h;
    return;
  }

  /* one row per string, with the contexts that reference it */
  const byVa = new Map();
  S.gate.ctxs.forEach((c) => { if (!byVa.has(c.va)) byVa.set(c.va, []); byVa.get(c.va).push(c); });
  h += '<h3 class="re-h3">' + T("النصوص", "The strings") + "</h3>";
  h += '<div class="re-scroll"><table class="re-tbl"><thead><tr><th>' + T("النص", "Text") + "</th><th>" +
    T("الكلمة", "Word") + "</th><th>" + T("الموقع", "Offset") + "</th><th>" + T("العنوان", "Address") + "</th><th>" +
    T("إشارات", "Refs") + "</th></tr></thead><tbody>";
  hits.slice(0, 200).forEach((hit, i) => {
    const n = (byVa.get(hit.va) || []).length;
    const on = S.gateSel === i;
    h += "<tr class='" + (on ? "on" : "") + "' data-hit='" + i + "'><td class='nm'>" + esc(hit.text.slice(0, 70)) +
      (hit.kind === "utf16" ? ' <i class="re-tag">UTF-16</i>' : "") + "</td><td>" + esc(hit.word) +
      "</td><td class='mono' dir='ltr'>0x" + hex(hit.offset, 6) + "</td><td class='mono' dir='ltr'>" + (hit.va >= 0 ? "0x" + hex(hit.va, 8) : "—") +
      "</td><td class='mono'>" + (n ? n : "—") + "</td></tr>";
  });
  h += "</tbody></table></div>";
  if (hits.length > 200) h += '<p class="re-note">' + T("معروض أول ٢٠٠ نص.", "First 200 strings shown.") + "</p>";

  const sel = S.gateSel;
  if (sel !== null && sel !== undefined && hits[sel]) {
    const hit = hits[sel];
    const refs = byVa.get(hit.va) || [];
    h += '<h3 class="re-h3">' + T("مين بيشاور على النص ده", "What references it") + "</h3>";
    if (!refs.length) {
      h += '<p class="re-note">' + T("مفيش إشارة مباشرة. العنوان ممكن يكون محسوب بطريقة غير مباشرة (جدول أو حساب)، وده مش هيتلقط بقراءة ثابتة.",
        "No direct reference. The address may be computed indirectly (a table or arithmetic), which a static read cannot follow.") + "</p>";
    } else {
      h += '<div class="re-repl">';
      refs.slice(0, 40).forEach((c) => {
        const x = c.ins[c.refIdx];
        const on = S.gateRef === c.refAddr;
        h += '<button type="button" class="re-mini' + (on ? " on" : "") + '" data-ref="' + c.refAddr + '"><span class="mono" dir="ltr">0x' +
          hex(x.address, 8) + " · " + esc(x.mnemonic) + " " + esc((x.opStr || "").slice(0, 30)) + "</span></button>";
      });
      h += "</div>";
    }

    const ctx = refs.find((c) => c.refAddr === S.gateRef);
    if (ctx) {
      const w = decisionWindow(ctx.ins, ctx.refIdx);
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
        const x = ctx.ins[j];
        if (!x) continue;
        const isCmp = j === w.cmpIdx || j === w.flagsIdx;
        const isJcc = j === w.jccIdx;
        const isZero = j === w.zeroIdx;
        const isRef = j === ctx.refIdx;
        const cls = isJcc ? "gatejcc" : isCmp ? "gatecmp" : isZero ? "gatezero" : isRef ? "gateref" : "";
        h += "<tr class='" + cls + "'><td class='mono dim' dir='ltr'>0x" + hex(x.address, 8) +
          "</td><td class='mono dim' dir='ltr'>" + Array.from(x.bytes).map(hex2).join(" ") +
          "</td><td class='mono ins' dir='ltr'>" + esc(x.mnemonic) + (x.opStr ? " <span class='ops'>" + esc(x.opStr) + "</span>" : "") +
          "</td><td class='fl'>" + (isJcc ? '<button type="button" class="re-mini" data-flip="' + x.address + '">' + T("اقلب الفرع", "Flip the branch") + "</button>" +
            '<button type="button" class="re-mini" data-nop="' + x.address + '">' + T("شيل الفرع", "Nop it out") + "</button>" : "") + "</td></tr>";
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
    const addr = parseInt(b.dataset.ref, 10);
    S.gateRef = S.gateRef === addr ? null : addr;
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

async function prepBranch(addr, mode) {
  const ctx = S.gate && S.gate.ctxs.find((c) => c.ins.some((x) => x.address === addr));
  if (!ctx) return;
  const x = ctx.ins.find((y) => y.address === addr);
  const off = offOfAddr(x.address);
  if (off < 0) { flash(T("مش لاقي بايتات الفرع ده في الملف.", "Those branch bytes are not in this file."), true); return; }
  const before = Array.from(await readAt(off, x.size));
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
  S.gatePrev = { offset: off, before, after, label, addr };
  renderGate();
}

async function applyGatePatch() {
  const p = S.gatePrev;
  if (!p) return;
  writeBytes(p.offset, Uint8Array.from(p.after), Uint8Array.from(p.before));
  S.edits.push({ offset: p.offset, before: p.before, after: p.after.slice(), at: Date.now(), undone: false });
  S.gatePrev = null;
  S.gate = null;
  await refreshDerived(false);
  S.tab = "edits";
  renderTabs();
  await renderPane();
}

/* ---- edits ---- */

async function renderEdits() {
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
    '<p class="re-note">' + T("بينزل ملف جديد باسم " + esc(S.name || "") + "-patched. الأصلي زي ما هو." + (S.stream && !S.work ? " الملف بيتقرا سلايس سلايس وانت بتنزّل، فمش محتاج يحمّله كله في الذاكرة." : ""),
      "Saves a new file named " + esc(S.name || "") + "-patched. The original stays as it is." + (S.stream && !S.work ? " The file is read slice by slice as it saves, so it never has to sit in memory whole." : "")) + "</p></div>";
  el.innerHTML = h;
  $("fixsum").addEventListener("change", (e) => { S.checksumFix = e.target.checked; });
  el.querySelectorAll("[data-undo]").forEach((b) => b.addEventListener("click", async () => {
    const idx = parseInt(b.dataset.undo, 10);
    const e = S.edits[idx];
    const later = S.edits.slice(idx + 1).some((x) => !x.undone);
    if (later) { flash(T("فيه تعديلات بعد ده. رجّعها من الآخر الأول.", "There are edits after this one. Undo from the end first."), true); return; }
    if (e.kind === "struct" && e.mode === "apk") {
      S.apkPending = (S.apkPending || []).filter((x) => x.entry.name !== e.entryName);
      if (e.snapshot) apkCache.set(e.entryName, e.snapshot);
      e.undone = true;
      await refreshApkState();
      await renderEdits();
      await renderStatus();
      return;
    }
    if (e.kind === "struct") {
      S.work = new Uint8Array(e.snapshot);
      e.undone = true;
      await refreshDerived(true);
      await renderEdits();
      await renderStatus();
      return;
    }
    if (e.offset + e.before.length > totalSize()) { flash(T("التعديل ده مش جوه الملف الحالي.", "That edit no longer fits the current file."), true); return; }
    e.undone = true;
    if (S.work) e.before.forEach((v, i) => { S.work[e.offset + i] = v; });
    else { rebuildOverlay(); e.undone = true; rebuildOverlay(); }
    await renderEdits();
    await renderStatus();
  }));
  $("dl").addEventListener("click", download);
  await renderStatus();
}

async function verify() {
  const total = totalSize();
  const changed = bytesChanged();
  const out = { ok: true, changed, parsed: null, lines: [] };
  let parsed;
  if (S.work) parsed = parseAny(S.work, S.work.length);
  else if (S.format === "pe" || S.format === "elf") {
    const buf = await readAt(0, S.windowEnd || Math.min(total, WINDOW_LIMIT));
    const p2 = S.format === "pe" ? parsePE(buf, total) : parseELF(buf, total);
    parsed = { format: p2 ? S.format : "bin", info: p2 };
  } else parsed = parseAny(await readAt(0, Math.min(total, 4096)), total);
  out.parsed = parsed;
  const orig = S.orig || S.info;
  if (S.format === "pe") {
    if (parsed.format !== "pe") { out.ok = false; out.lines.push(T("الترويسة بقت غير صالحة: الملف مش PE بعد التعديل.", "The header no longer parses: the file is not a PE any more.")); }
    else {
      out.lines.push(T("PE32 سليم بعد التعديل · ", "Still a valid PE · ") + parsed.info.kind + " · " + parsed.info.numSections + " " + T("سكشن", "sections"));
      if (orig && parsed.info.entry !== orig.entry) out.lines.push(T("نقطة الدخول اتغيّرت: 0x", "Entry point changed: 0x") + hex(parsed.info.entry, 8));
      const buf = S.work ? S.work : await readAt(0, S.windowEnd || Math.min(total, WINDOW_LIMIT));
      const r2 = RES.parseResources(buf, parsed.info);
      if (S.res && !r2) { out.ok = false; out.lines.push(T("الموارد اختفت بعد التعديل.", "The resources are gone after this edit.")); }
      else if (r2) {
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
  out.lines.push(T("البايتات المتغيّرة: ", "Bytes changed: ") + changed);
  return out;
}

async function renderStatus() {
  const box = $("status");
  if (!box) return;
  const v = await verify();
  box.className = "re-status " + (v.ok ? "good" : "bad");
  box.innerHTML = "<b>" + (v.ok ? T("النسخة سليمة", "The copy is intact") : T("التعديل كسر الملف", "This edit broke the file")) + "</b><span>" + v.lines.join(" · ") + "</span>";
}

function patchedName() {
  const dot = S.name.lastIndexOf(".");
  return (dot > 0 ? S.name.slice(0, dot) : S.name) + "-patched" + (dot > 0 ? S.name.slice(dot) : "");
}

function checksumAdd(sum, buf, base, csOff) {
  let s = sum;
  for (let i = 0; i < buf.length; i += 2) {
    const abs = base + i;
    let lo = buf[i];
    let hi = i + 1 < buf.length ? buf[i + 1] : 0;
    if (abs + 1 >= csOff && abs <= csOff + 3) { lo = 0; hi = 0; }
    s += lo | (hi << 8);
    if (s > 0xffffffff) s = (s & 0xffff) + 1;
  }
  return s;
}

function checksumFold(sum, len) {
  let s = sum;
  while (s >> 16) s = (s & 0xffff) + (s >>> 16);
  return (s + len) >>> 0;
}

async function download() {
  if (S.format === "apk" && S.apkPending && S.apkPending.length) {
    flash(T("في مدخلات مستنية إعادة بناء. دوس «أعد بناء الـ APK» في تاب APK — التنزيل العادي مش هيجيبها.",
      "Some entries are waiting for a rebuild. Press the rebuild button in the APK tab - the plain download will not carry them."), true);
    S.tab = "apk"; renderTabs(); await renderPane();
    return;
  }
  const v = await verify();
  if (!v.ok) {
    flash(T("مش هينزل ملف مكسور. رجّع التعديل الأول.", "Not saving a broken file. Undo the edit first."), true);
    S.tab = "edits"; renderTabs(); await renderPane();
    return;
  }
  const name = patchedName();
  const info = (v.parsed && v.parsed.info) || S.cur || S.info;
  const csOff = S.format === "pe" && S.checksumFix && info ? info.peOffset + 4 + 20 + 64 : -1;

  if (S.work) {
    const out = new Uint8Array(S.work);
    if (csOff >= 0) {
      const sum = peChecksum(out, csOff);
      out[csOff] = sum & 0xff; out[csOff + 1] = (sum >>> 8) & 0xff;
      out[csOff + 2] = (sum >>> 16) & 0xff; out[csOff + 3] = (sum >>> 24) & 0xff;
    }
    saveBlob(new Blob([out], { type: "application/octet-stream" }), name);
    $("lastdl").textContent = T("اتنزّل: ", "Saved: ") + name + " · " + fmtSize(out.length) + " · sha256 " + sha256(out).slice(0, 24) + "…";
    return;
  }

  const size = totalSize();
  const parts = [];
  let sum = 0;
  let p = 0;
  while (p < size) {
    const n = Math.min(CHUNK, size - p);
    const buf = new Uint8Array(await readAt(p, n));
    parts.push(buf);
    if (csOff >= 0) sum = checksumAdd(sum, buf, p, csOff);
    p += n;
    setBusy(T("بجهّز النسخة", "Building the copy"), p / Math.max(1, size), fmtSize(p) + " / " + fmtSize(size));
    await new Promise((r) => setTimeout(r, 0));
  }
  if (csOff >= 0) {
    const val = checksumFold(sum, size);
    const pi = Math.floor(csOff / CHUNK), po = csOff % CHUNK;
    const part = parts[pi];
    if (part && po + 3 < part.length) {
      part[po] = val & 0xff; part[po + 1] = (val >>> 8) & 0xff;
      part[po + 2] = (val >>> 16) & 0xff; part[po + 3] = (val >>> 24) & 0xff;
    }
  }
  const h = hashStream();
  for (const part of parts) h.update(part);
  const dig = h.digest();
  clearBusy();
  saveBlob(new Blob(parts, { type: "application/octet-stream" }), name);
  $("lastdl").textContent = T("اتنزّل: ", "Saved: ") + name + " · " + fmtSize(size) + " · sha256 " + dig.sha256.slice(0, 24) + "…";
}

/* ---- disassembly: a window around what you asked for ---- */

function disasmTargets() {
  const i = S.info;
  const out = [];
  if (S.format === "apk") return out;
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

async function renderDisasmShell() {
  const el = $("pane-disasm");
  if (S.format === "apk") {
    el.innerHTML = '<p class="re-note">' + T("كود APK هو Dalvik جوه classes.dex، مش تعليمات x86. افتح تاب APK واختار كلاس تشوف تعليماته.",
      "An APK's code is Dalvik inside classes.dex, not x86. Open the APK tab and pick a class to see its instructions.") + "</p>";
    return;
  }
  const targets = disasmTargets();
  if (!targets.length) {
    el.innerHTML = '<p class="re-note">' + T("مفيش سكشن قابل للتنفيذ في الملف ده.", "This file has no executable section.") + "</p>";
    return;
  }
  let h = '<div class="re-disbar"><label>' + T("من", "From") + ' <select id="disat">' +
    targets.map((t, i) => '<option value="' + i + '">' + esc(t.label) + "</option>").join("") + "</select></label>" +
    '<label>' + T("عدد التعليمات", "Instructions") + ' <select id="discount"><option>40</option><option selected>80</option><option>160</option><option>400</option><option>2000</option><option value="20000">' + T("نافذة أوسع", "wider window") + "</option></select></label>" +
    '<button type="button" class="ink" id="disgo">' + T("فكّك", "Disassemble") + "</button>" +
    '<span class="re-count mono" id="disver"></span></div>';
  h += '<div id="disout" class="re-disout"><p class="re-note">' + T("المحرك Capstone محوّل لـ WebAssembly، بينزل أول مرة بس لما تضغط فكّك (1.7 ميجا).",
    "The engine is Capstone compiled to WebAssembly. It loads once, only when you press Disassemble (1.7 MB).") + "</p></div>";
  h += '<p class="re-note">' + T("دي تعليمات الآلة الحقيقية من ملفك، مش تمثيل. مفيش هنا إعادة بناء للكود المصدري (decompiler): ده محتاج أداة على جهازك. التفكيك بيتقرا حوالين العنوان اللي انت واقف عنده، مش السكشن كله مرة واحدة.",
    "These are the real machine instructions from your file, not a mock. There is no decompiler here: rebuilding source needs a desktop tool. Disassembly reads a window around the address you are looking at, not a whole section at once.") + "</p>";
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
      const buf = await readAt(t.offset, Math.min(t.len || 4096, 65536));
      res = await engine.disassemble(buf, { arch, address: t.address, offset: 0, count, length: buf.length });
    } else {
      const WINDOW = 32768;
      const total = Math.min(t.len || 262144, 262144);
      let off = t.offset, addr = t.address, guard = 0, version = "";
      const acc = [];
      while (acc.length < count && guard++ < 64 && off - t.offset < total) {
        const len = Math.min(WINDOW, total - (off - t.offset));
        const buf = await readAt(off, len);
        let want = Math.max(32, Math.min(count - acc.length, Math.ceil(buf.length / 2)));
        let r = null;
        for (let attempt = 0; attempt < 6 && !r; attempt++) {
          try {
            r = await engine.disassemble(buf, { arch, address: addr, offset: 0, count: want, length: buf.length });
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
  busyEl();
  $("pick").addEventListener("click", () => input.click());
  input.addEventListener("change", () => { const f = input.files[0]; input.value = ""; takeFile(f); });
  ["dragenter", "dragover"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("hot"); }));
  ["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("hot"); }));
  drop.addEventListener("drop", (e) => { if (e.dataTransfer.files.length) takeFile(e.dataTransfer.files[0]); });
  document.querySelectorAll(".re-tab").forEach((t) => t.addEventListener("click", () => {
    S.tab = t.dataset.pane;
    renderTabs();
    renderPane();
  }));
  $("again").addEventListener("click", () => {
    $("work").hidden = true;
    drop.hidden = false;
    showDropErr("");
    clearBusy();
    cache.clear();
    S.file = null; S.bytes = null; S.work = null; S.ov = []; S.info = null; S.edits = [];
    S.strings = []; S.gate = null; S.apk = null; S.hash = null;
    S.strToken++; S.entToken++; S.hashToken++; S.gateToken++;
  });
  new MutationObserver(() => {
    if (!S.file) return;
    renderFileBar();
    renderTabs();
    renderPane();
  }).observe(document.documentElement, { attributes: true, attributeFilter: ["lang", "dir"] });
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
  else boot();
}

/* ---- APK: the archive, the manifest, the dex, the resource strings ---- */

const apkCache = new Map();

function apkReadRange(off, len) {
  return readAt(off, len);
}

async function loadApk() {
  if (!S.file) return;
  S.apkBusy = true;
  S.apkMsg = null;
  setBusy(T("بقرا الأرشيف والمانيفست والـ dex", "Reading the archive, the manifest and the dex"), 0.2, fmtSize(totalSize()));
  await new Promise((r) => setTimeout(r, 0));
  try {
    S.apk = await APK.openApk(apkReadRange, totalSize());
    apkCache.clear();
    setBusy(T("بقرا الأرشيف والمانيفست والـ dex", "Reading the archive, the manifest and the dex"), 0.9,
      S.apk.entries.length + T(" مدخل · ", " entries · ") + S.apk.dex.reduce((n, d) => n + d.classes.length, 0) + T(" كلاس", " classes"));
  } catch (err) {
    S.apk = null;
    S.apkMsg = { bad: true, text: T("مش قادر أقرا الأرشيف: ", "Could not read the archive: ") + (err && err.message ? err.message : String(err)) };
  }
  S.apkBusy = false;
  clearBusy();
  renderFileBar();
  hashPass().catch(() => {});
  stringsPass().catch(() => {});
  if (S.tab === "apk") await renderApk();
}

async function apkEntryBytes(entry) {
  if (apkCache.has(entry.name)) return apkCache.get(entry.name);
  const bytes = await APK.readEntry(apkReadRange, entry);
  apkCache.set(entry.name, bytes);
  return bytes;
}

function apkEntryOf(name) {
  return S.apk ? S.apk.entries.find((e) => e.name === name) : null;
}

/* patch a range inside an entry: in place when the entry is stored and the
   length does not change, a rebuilt archive otherwise */
async function apkPatchEntry(entry, contentOff, after, label) {
  const original = await apkEntryBytes(entry);
  if (contentOff < 0 || contentOff + after.length > original.length) {
    S.apkMsg = { bad: true, text: T("التعديل بره محتوى المدخل.", "That patch falls outside the entry.") };
    return false;
  }
  const before = Array.from(original.subarray(contentOff, contentOff + after.length));
  const patched = new Uint8Array(original);
  patched.set(after, contentOff);
  const inPlace = entry.stored && after.length === original.length;
  if (inPlace) {
    writeBytes(entry.dataOff + contentOff, Uint8Array.from(after), Uint8Array.from(before));
    /* the archive's own CRC has to follow the bytes, or the APK will not verify */
    const crc = APK.crc32(patched);
    const crcBytes = [crc & 0xff, (crc >>> 8) & 0xff, (crc >>> 16) & 0xff, (crc >>> 24) & 0xff];
    const lhBefore = Array.from(await readAt(entry.localOff + 14, 4));
    writeBytes(entry.localOff + 14, Uint8Array.from(crcBytes), Uint8Array.from(lhBefore));
    if (entry.cdOff !== undefined && entry.cdOff >= 0) {
      const cdBefore = Array.from(await readAt(entry.cdOff + 16, 4));
      writeBytes(entry.cdOff + 16, Uint8Array.from(crcBytes), Uint8Array.from(cdBefore));
      S.edits.push({ offset: entry.cdOff + 16, before: cdBefore, after: crcBytes.slice(), at: Date.now(), undone: false });
    }
    S.edits.push({ offset: entry.localOff + 14, before: lhBefore, after: crcBytes.slice(), at: Date.now(), undone: false });
    S.edits.push({ offset: entry.dataOff + contentOff, before, after: Array.from(after), at: Date.now(), undone: false });
    entry.crc = crc;
    apkCache.set(entry.name, patched);
    S.apkMsg = { bad: false, text: T(label + " · اتطبّق في نفس المكان، والـ CRC بتاع الأرشيف اتصلّح. نفس المساحة بالظبط.",
      label + " · applied in place, and the archive CRC was fixed to match. Same size, same offsets.") };
    await refreshDerived(false);
    return true;
  }
  /* a different length, or a deflated entry: rebuild the archive */
  apkCache.set(entry.name, patched);
  if (!S.apkPending) S.apkPending = [];
  S.apkPending = S.apkPending.filter((x) => x.entry.name !== entry.name);
  S.apkPending.push({ entry, content: patched, label, oldSize: original.length });
  S.apkMsg = {
    bad: false,
    text: T(label + " · المدخل ده مضغوط، فمش هينفع نفس المساحة: التعديل جاهز وأول ما تدوس «أعد بناء الـ APK» بيتبني ملف جديد بالكامل. الـ APK الجديد لازم يتوقّع تاني على جهازك قبل ما الموبايل يقبله.",
      label + " · this entry is deflated, so the same space does not work: the change is ready and pressing \"Rebuild the APK\" builds a whole new file. The new APK has to be re-signed on your machine before a phone will install it."),
  };
  return false;
}

async function apkRepack() {
  const pending = S.apkPending || [];
  const files = [];
  const entries = S.apk.entries;
  setBusy(T("بجهّز الأرشيف الجديد", "Rebuilding the archive"), 0, "");
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (e.encrypted) { files.push({ name: e.name, data: new Uint8Array(0), deflate: false }); continue; }
    const hit = pending.find((x) => x.entry.name === e.name);
    const data = hit ? hit.content : await apkEntryBytes(e);
    files.push({ name: e.name, data, deflate: e.deflated });
    setBusy(T("بجهّز الأرشيف الجديد", "Rebuilding the archive"), (i + 1) / entries.length, e.name);
    if (i % 8 === 0) await new Promise((r) => setTimeout(r, 0));
  }
  const out = await APK.buildZip(files, (f) => setBusy(T("بضغط", "Compressing"), f, ""));
  clearBusy();
  const dot = S.name.lastIndexOf(".");
  const name = (dot > 0 ? S.name.slice(0, dot) : S.name) + "-patched.apk";
  saveBlob(new Blob(out.parts, { type: "application/vnd.android.package-archive" }), name);
  $("lastdl").textContent = T("اتنزّل: ", "Saved: ") + name + " · " + fmtSize(out.size) +
    T(" · مش موقّع: وقّعه على جهازك قبل التثبيت.", " · unsigned: sign it on your machine before installing.");
  S.apkPending = [];
  S.apkMsg = {
    bad: false,
    text: T("الأرشيف الجديد نزل. مش موقّع، والموبايل مش هيقبله كده. على جهازك: zipalign -p 4 in.apk aligned.apk ثم apksigner sign --ks keystore.jks --out final.apk aligned.apk",
      "The new archive downloaded. It is unsigned, and a phone will not install it as it is. On your machine: zipalign -p 4 in.apk aligned.apk, then apksigner sign --ks keystore.jks --out final.apk aligned.apk"),
  };
  await renderApk();
}

function apkFacts(a) {
  const m = a.manifest;
  let h = '<div class="re-grid">' +
    kv(T("المدخلات", "Entries"), String(a.entries.length)) +
    kv(T("classes.dex", "classes.dex"), a.dex.length ? a.dex.map((d) => d.name).join(" · ") : T("مفيش", "none")) +
    kv(T("الكلاسات", "Classes"), String(a.dex.reduce((n, d) => n + d.classes.length, 0))) +
    kv(T("الدوال", "Methods"), String(a.dex.reduce((n, d) => n + d.methods.length, 0))) +
    kv(T("مكتبات .so", ".so libraries"), String(a.libs.length)) +
    kv(T("نصوص resources.arsc", "resources.arsc strings"), a.arsc ? String(a.arsc.strings.length) : T("مفيش", "none")) +
    "</div>";
  if (m) {
    h += '<div class="re-grid">' +
      kv("Package", esc(m.package || "—")) +
      kv("Version", esc((m.versionName || "—") + " (" + (m.versionCode || "?") + ")")) +
      kv("minSdk / targetSdk", esc((m.minSdk || "?") + " / " + (m.targetSdk || "?"))) +
      kv(T("الأذونات", "Permissions"), String(m.permissions.length)) +
      kv(T("المكوّنات", "Components"), String(m.components.length)) +
      kv(T("مكوّنات مُصدَّرة", "Exported components"), String(m.components.filter((c) => c.exported === "true").length)) +
      "</div>";
  }
  return h;
}

async function renderApk() {
  const el = $("pane-apk");
  if (S.format !== "apk") {
    el.innerHTML = '<p class="re-note">' + T("التاب ده بيفتح ملفات APK. الملف اللي فاتحه دلوقتي مش APK.",
      "This tab opens APK files. The file open now is not an APK.") + "</p>";
    return;
  }
  if (S.apkBusy) {
    el.innerHTML = '<p class="re-note">' + T("بقرا الأرشيف…", "Reading the archive…") + "</p>";
    return;
  }
  if (!S.apk) {
    el.innerHTML = '<p class="re-note bad">' + esc(S.apkMsg ? S.apkMsg.text : T("مقدرتش أفتح الأرشيف.", "Could not open the archive.")) + "</p>";
    return;
  }
  const a = S.apk;
  let h = '<div class="re-cov"><div class="re-covr"><span>' + T("إيه ده", "What this is") + "</span><p>" +
    T("الـ APK بيتقرا هنا كأرشيف ZIP: كل مدخل بحجمه وضغطه و CRC، والمانيفست بيتفك من الصيغة الثنائية لـ XML مقروء، و classes.dex بيتفك لتعليمات Dalvik بعناوين حقيقية. أي تعديل على مدخل مضغوط معناه إعادة بناء الأرشيف، ولازم توقيع بعدها على جهازك.",
      "The APK is read here as a ZIP archive: every entry with its size, compression and CRC, the manifest decoded from binary XML into readable XML, and classes.dex decoded to Dalvik instructions with real offsets. Any change to a deflated entry means rebuilding the archive, and signing it afterwards on your machine.") +
    "</p></div></div>";
  if (S.apkMsg) {
    h += '<div class="re-status ' + (S.apkMsg.bad ? "bad" : "good") + '"><b>' +
      (S.apkMsg.bad ? T("مش هيحصل", "Not done") : T("اتعمل", "Done")) + "</b><span>" + esc(S.apkMsg.text) + "</span></div>";
  }
  h += apkFacts(a);

  /* manifest */
  h += '<h3 class="re-h3">' + T("المانيفست", "AndroidManifest.xml") + "</h3>";
  if (a.manifest) {
    const m = a.manifest;
    h += '<p class="re-note">' + T("مفكوك من الصيغة الثنائية. الأذونات والمكوّنات مستخرجة من نفس الشجرة.",
      "Decoded from binary XML. The permissions and components come out of the same tree.") + "</p>";
    h += '<div class="re-scroll re-xml"><pre class="mono" dir="ltr">' + esc(a.manifestXml.split("\n").slice(0, 220).join("\n")) + "</pre></div>";
    if (a.manifestXml.split("\n").length > 220) h += '<p class="re-note">' + T("معروض أول ٢٢٠ سطر.", "First 220 lines shown.") + "</p>";
    if (m.permissions.length) {
      h += '<h3 class="re-h3">' + T("الأذونات", "Permissions") + " (" + m.permissions.length + ")</h3>";
      h += '<div class="re-scroll re-perms"><ul class="re-exp">' +
        m.permissions.slice(0, 200).map((p) => '<li><span class="mono" dir="ltr">' + esc(p) + "</span></li>").join("") + "</ul></div>";
    }
    if (m.components.length) {
      h += '<h3 class="re-h3">' + T("المكوّنات", "Components") + " (" + m.components.length + ")</h3>";
      h += '<div class="re-scroll"><table class="re-tbl"><thead><tr><th>' + T("النوع", "Type") + "</th><th>" + T("الاسم", "Name") +
        "</th><th>exported</th><th>" + T("إذن", "Permission") + "</th></tr></thead><tbody>";
      m.components.slice(0, 200).forEach((c) => {
        h += "<tr><td>" + esc(c.type) + "</td><td class='mono' dir='ltr'>" + esc(c.name) + "</td><td class='mono'>" +
          (c.exported === "" ? "—" : esc(c.exported)) + "</td><td class='mono' dir='ltr'>" + esc(c.permission || "—") + "</td></tr>";
      });
      h += "</tbody></table></div>";
    }
  } else {
    h += '<p class="re-note">' + T("مفيش AndroidManifest.xml مقروء في الأرشيف.", "No readable AndroidManifest.xml in the archive.") + "</p>";
  }

  /* entries */
  h += '<h3 class="re-h3">' + T("الأرشيف", "The archive") + " (" + a.entries.length + ")</h3>";
  const q = (S.apkQuery || "").toLowerCase();
  const list = q ? a.entries.filter((e) => e.name.toLowerCase().includes(q)) : a.entries;
  h += '<div class="re-strbar"><input id="apkq" type="search" value="' + esc(S.apkQuery || "") + '" placeholder="' +
    T("دوّر في أسماء المدخلات", "Search the entry names") + '" aria-label="' + T("دوّر في أسماء المدخلات", "Search the entry names") + '">' +
    '<span class="re-count">' + list.length.toLocaleString() + " / " + a.entries.length.toLocaleString() + "</span></div>";
  h += '<div class="re-scroll"><table class="re-tbl"><thead><tr><th>' + T("الاسم", "Name") + "</th><th>" + T("الحجم", "Size") +
    "</th><th>" + T("مضغوط", "Packed") + "</th><th>" + T("الطريقة", "Method") + "</th><th>CRC32</th><th></th></tr></thead><tbody>";
  list.slice(0, 300).forEach((e) => {
    h += "<tr><td class='mono' dir='ltr'>" + esc(e.name) + (e.encrypted ? ' <i class="re-tag">enc</i>' : "") +
      "</td><td class='mono'>" + fmtSize(e.usize) + "</td><td class='mono'>" + fmtSize(e.csize) +
      "</td><td class='mono'>" + (e.stored ? "store" : e.deflated ? "deflate" : "?" + e.method) +
      "</td><td class='mono' dir='ltr'>" + hex(e.crc, 8) + "</td><td class='fl'>" +
      '<button type="button" class="re-mini" data-aexp="' + esc(e.name) + '">' + T("نزّل المدخل", "Save entry") + "</button>" +
      "</td></tr>";
  });
  h += "</tbody></table></div>";
  if (list.length > 300) h += '<p class="re-note">' + T("معروض أول ٣٠٠ مدخل.", "First 300 entries shown.") + "</p>";

  /* dex */
  h += '<h3 class="re-h3">' + T("كود Dalvik", "Dalvik code") + "</h3>";
  if (!a.dex.length) {
    h += '<p class="re-note">' + T("مفيش classes.dex مقروء في الأرشيف.", "No readable classes.dex in the archive.") + "</p>";
  } else {
    const dex = a.dex[0];
    h += '<div class="re-grid">' +
      kv(T("نص الدكس", "Dex version"), dex.version) +
      kv(T("نصوص", "Strings"), dex.counts.strings.toLocaleString()) +
      kv(T("أنواع", "Types"), dex.counts.types.toLocaleString()) +
      kv(T("بروتوكولات", "Protos"), dex.counts.protos.toLocaleString()) +
      kv(T("حقول", "Fields"), dex.counts.fields.toLocaleString()) +
      kv(T("دوال", "Methods"), dex.counts.methods.toLocaleString()) +
      kv(T("كلاسات", "Classes"), dex.counts.classes.toLocaleString()) +
      "</div>";
    const cq = (S.apkClassQuery || "").toLowerCase();
    const classes = cq ? dex.classes.filter((c) => c.name.toLowerCase().includes(cq)) : dex.classes;
    h += '<div class="re-strbar"><input id="apkcq" type="search" value="' + esc(S.apkClassQuery || "") + '" placeholder="' +
      T("دوّر في الكلاسات", "Search the classes") + '" aria-label="' + T("دوّر في الكلاسات", "Search the classes") + '">' +
      '<span class="re-count">' + classes.length.toLocaleString() + " / " + dex.classes.length.toLocaleString() + "</span></div>";
    h += '<div class="re-scroll re-cls"><table class="re-tbl"><thead><tr><th>' + T("الكلاس", "Class") + "</th><th>" +
      T("دوال", "Methods") + "</th><th></th></tr></thead><tbody>";
    classes.slice(0, 200).forEach((c) => {
      const on = S.apkSel && S.apkSel.classIdx === c.idx;
      h += "<tr class='" + (on ? "on" : "") + "'><td class='mono' dir='ltr'>" + esc(c.name) + "</td><td class='mono'>" + c.methods.length +
        "</td><td class='fl'><button type='button' class='re-mini' data-acls='" + c.idx + "'>" + (on ? T("اقفل", "Close") : T("افتح", "Open")) + "</button></td></tr>";
      if (on) {
        h += "<tr><td colspan='3'><div class='re-scroll re-mth'><table class='re-tbl'><tbody>";
        c.methods.slice(0, 400).forEach((m, k) => {
          h += "<tr><td class='mono' dir='ltr'>" + esc(m.name) + "(" + esc(m.params.join("")) + ")" + esc(m.ret) +
            "</td><td class='mono dim'>0x" + hex(m.codeOff, 6) + "</td><td class='fl'>" +
            '<button type="button" class="re-mini" data-amth="' + c.idx + ":" + k + '">' + T("افكك", "Disassemble") + "</button></td></tr>";
        });
        h += "</tbody></table></div></td></tr>";
      }
    });
    h += "</tbody></table></div>";
    if (classes.length > 200) h += '<p class="re-note">' + T("معروض أول ٢٠٠ كلاس.", "First 200 classes shown.") + "</p>";

    if (S.apkSel && S.apkSel.method) {
      const info = apkMethodView(dex, S.apkSel);
      if (info) {
        h += '<h3 class="re-h3">' + T("التفكيك", "Disassembly") + ": <span class='mono' dir='ltr'>" + esc(info.cls.name + "->" + info.m.name) + "</span></h3>";
        h += '<div class="re-grid">' + kv(T("المسجلات", "Registers"), String(info.code.registers)) +
          kv("ins / outs", info.code.ins + " / " + info.code.outs) +
          kv(T("التعليمات", "Instructions"), info.dis.instructions.length.toLocaleString()) +
          kv(T("وحدات الكود", "Code units"), info.code.insnsSize.toLocaleString()) +
          kv(T("اتقروا كلهم", "Walked exactly"), info.dis.consumed === info.code.insnsSize ? T("أيوه", "yes") : T("لأ", "no")) +
          "</div>";
        if (info.dis.consumed !== info.code.insnsSize) {
          h += '<p class="re-note bad">' + T("التفكيك وقف عند " + info.dis.consumed + " من " + info.code.insnsSize + " وحدة. مش هعرض اللي بعده كأنه تعليمات.",
            "The walk stopped at " + info.dis.consumed + " of " + info.code.insnsSize + " units. The rest is not shown as if it were instructions.") + "</p>";
        }
        h += '<div class="re-scroll re-dis"><table class="re-tbl dis"><thead><tr><th>' + T("العنوان", "Offset") + "</th><th>" +
          T("الحجم", "Size") + "</th><th>" + T("التعليمة", "Instruction") + "</th><th></th></tr></thead><tbody>";
        info.dis.instructions.slice(0, 600).forEach((ins) => {
          h += "<tr><td class='mono dim' dir='ltr'>0x" + hex(ins.offset * 2, 4) + "</td><td class='mono dim'>" + ins.size +
            "</td><td class='mono ins' dir='ltr'>" + esc(ins.text) + "</td><td class='fl'>" +
            '<button type="button" class="re-mini" data-anop="' + info.cls.idx + ":" + S.apkSel.methodIdx + ":" + ins.offset + '">' + T("nop", "nop") + "</button></td></tr>";
        });
        h += "</tbody></table></div>";
        h += '<p class="re-note">' + T("«nop» بتحط nop مكان التعليمة بنفس عدد الوحدات بالظبط، فالمساحة ما بتتغيّرش. لو المدخل مضغوط، التعديل بيتبني في أرشيف جديد.",
          "\"nop\" puts a nop over that instruction in exactly the same number of units, so the space does not change. If the entry is deflated, the change goes into a rebuilt archive.") + "</p>";
      }
    }
  }

  /* resources.arsc */
  h += '<h3 class="re-h3">' + T("نصوص resources.arsc", "resources.arsc strings") + "</h3>";
  if (!a.arsc) {
    h += '<p class="re-note">' + T("مفيش resources.arsc مقروء.", "No readable resources.arsc.") + "</p>";
  } else {
    h += '<p class="re-note">' + T(a.arsc.strings.length.toLocaleString() + " نص في المجمّع العام. معروض أول ٣٠٠.",
      a.arsc.strings.length.toLocaleString() + " strings in the global pool. First 300 shown.") + "</p>";
    h += '<div class="re-scroll re-strlist"><ul class="re-exp">' +
      a.arsc.strings.slice(0, 300).map((s) => '<li class="mono" dir="ltr">' + esc(s) + "</li>").join("") + "</ul></div>";
  }

  /* libs */
  if (a.libs.length) {
    h += '<h3 class="re-h3">' + T("مكتبات", "Libraries") + " (" + a.libs.length + ")</h3>";
    h += '<div class="re-scroll"><table class="re-tbl"><tbody>';
    a.libs.slice(0, 100).forEach((e) => {
      h += "<tr><td class='mono' dir='ltr'>" + esc(e.name) + "</td><td class='mono'>" + fmtSize(e.usize) + "</td></tr>";
    });
    h += "</tbody></table></div>";
    h += '<p class="re-note">' + T("مكتبات .so هي ELF عادي: نزّل المدخل وافتحه في نفس الصفحة وهو بيتقرا بنفس قارئ ELF.",
      "A .so is a plain ELF: save the entry and open it in this same page, where the ELF reader takes it.") + "</p>";
  }

  /* signing */
  h += '<h3 class="re-h3">' + T("قبل ما تحطه على موبايل", "Before it goes on a phone") + "</h3>";
  h += '<p class="re-note">' + T("الـ APK المعدّل مش موقّع، وأندرويد مش هيثبّته كده. التوقيع بيحصل على جهازك بمفتاحك انت: zipalign -p 4 patched.apk aligned.apk ثم apksigner sign --ks keystore.jks --out final.apk aligned.apk. المفتاح لازم يكون نفس مفتاح النسخة الأصلية لو بتحدّث تطبيق متثبّت.",
    "A patched APK is not signed, and Android will not install it as it is. Signing happens on your machine with your key: zipalign -p 4 patched.apk aligned.apk, then apksigner sign --ks keystore.jks --out final.apk aligned.apk. It has to be the same key as the original build if you are updating an installed app.") + "</p>";
  if (S.apkPending && S.apkPending.length) {
    h += '<div class="re-gprev"><b>' + T("جاهز لإعادة البناء: ", "Ready to rebuild: ") + esc(S.apkPending.map((x) => x.label).join(" · ")) + "</b>" +
      '<span class="mono" dir="ltr">' + esc(S.apkPending.map((x) => x.entry.name + " " + fmtSize(x.oldSize)).join(" · ")) + "</span>" +
      '<span class="re-resbar"><button type="button" class="ink" id="apkrepack">' + T("أعد بناء الـ APK ونزّله", "Rebuild the APK and download it") + "</button>" +
      '<button type="button" class="re-mini" id="apkcancel">' + T("إلغاء", "Cancel") + "</button></span></div>";
  }

  el.innerHTML = h;

  const qi = $("apkq");
  if (qi) qi.addEventListener("input", () => { S.apkQuery = qi.value; renderApk(); });
  const ci = $("apkcq");
  if (ci) ci.addEventListener("input", () => { S.apkClassQuery = ci.value; renderApk(); });
  el.querySelectorAll("[data-aexp]").forEach((b) => b.addEventListener("click", async () => {
    const e = apkEntryOf(b.dataset.aexp);
    if (!e) return;
    const bytes = await apkEntryBytes(e);
    saveBlob(new Blob([bytes], { type: "application/octet-stream" }), e.name.replace(/\//g, "_"));
  }));
  el.querySelectorAll("[data-acls]").forEach((b) => b.addEventListener("click", () => {
    const idx = parseInt(b.dataset.acls, 10);
    S.apkSel = S.apkSel && S.apkSel.classIdx === idx ? null : { classIdx: idx };
    renderApk();
  }));
  el.querySelectorAll("[data-amth]").forEach((b) => b.addEventListener("click", () => {
    const [ci2, mi] = b.dataset.amth.split(":").map((x) => parseInt(x, 10));
    S.apkSel = { classIdx: ci2, methodIdx: mi, method: true };
    renderApk();
  }));
  el.querySelectorAll("[data-anop]").forEach((b) => b.addEventListener("click", async () => {
    const [ci2, mi, off] = b.dataset.anop.split(":").map((x) => parseInt(x, 10));
    await apkNopInstruction(ci2, mi, off);
  }));
  const rp = $("apkrepack");
  if (rp) rp.addEventListener("click", apkRepack);
  const cc = $("apkcancel");
  if (cc) cc.addEventListener("click", () => { S.apkPending = []; S.apkMsg = null; renderApk(); });
}

function apkMethodView(dex, sel) {
  const cls = dex.classes[sel.classIdx];
  if (!cls) return null;
  const m = cls.methods[sel.methodIdx];
  if (!m || !m.codeOff) return null;
  const code = APK.readCode(dex, m.codeOff);
  if (!code) return null;
  const dis = APK.disasmMethod(dex, code);
  return { cls, m, code, dis };
}

async function apkNopInstruction(classIdx, methodIdx, off) {
  const a = S.apk;
  if (!a || !a.dex.length) return;
  const dex = a.dex[0];
  const info = apkMethodView(dex, { classIdx, methodIdx });
  if (!info) return;
  const ins = info.dis.instructions.find((x) => x.offset === off);
  if (!ins) return;
  const contentOff = info.code.insnsOff + off * 2;
  const after = new Uint8Array(ins.size * 2);
  const label = T("nop مكان " + ins.text.slice(0, 40), "nop over " + ins.text.slice(0, 40));
  const ok = await apkPatchEntry(dex.entry, contentOff, after, label);
  if (ok) S.apkMsg.text += T(" · الدالة دي بقيت " + (info.dis.instructions.length) + " تعليمة زي ما هي.", "");
  await renderApk();
}

/* ======================= the ask tab =======================
   One sentence in, one real operation out. The parser and the byte work live
   in assets/re/ask.js; this is the state, the plan card and the apply. */

const ASK_LIMIT = () => T(
  "الخانة دي بتفهم جملة واحدة لكل طلب، وعلى العمليات اللي تحت بس. مفيش سيرفر ولا إنترنت ولا موديل ذكاء اصطناعي: الصفحة بتقرا جملتك، بتقولك هتعمل إيه بالظبط وفي أنهي حتة، وبتنفّذه على الملف اللي فاتحه بعد ما توافق — والتعديل بيدخل ليستة التعديل زي أي تعديل بإيدك، وبيعدّي على نفس الفحص قبل التنزيل. لو الجملة مش من الحاجات اللي فاهماها، بتقولك مش فاهمة وبتعدّد اللي بتفهمه بدل ما تخترع حاجة.",
  "This box handles one sentence per request, and only the operations listed below. No server, no internet, no AI model: the page reads your sentence, tells you exactly what it will do and where, and does it on the file you opened once you agree - the change lands in the edits log like one you made by hand, and goes through the same check before download. If the sentence is not one of the ones it understands, it says so and lists what it does understand instead of inventing something."
);

const ASK_EXAMPLES = [
  { ar: "غيّر اسم التطبيق لـ MyApp", en: "change the app name to MyApp" },
  { ar: "خلي النسخة 2.4.1", en: "set the version to 2.4.1" },
  { ar: "شيل إذن الكاميرا", en: "remove the camera permission" },
  { ar: "بدّل كلمة trial بكلمة full", en: "replace trial with full" },
  { ar: "شيل شرط الترخيص", en: "remove the licence check" },
  { ar: "غيّر الأيقونة", en: "change the icon" },
  { ar: "إيه الأذونات اللي بيطلبها؟", en: "what permissions does it ask for?" },
];

const askSay = (o) => { S.ask.log.push(Object.assign({ who: "desk" }, o)); };

function askMsgHtml(m, i) {
  if (m.who === "me") return '<div class="re-askm me"><p class="re-askb">' + esc(m.text) + "</p></div>";
  let h = '<div class="re-askm desk">';
  if (m.text) h += '<p class="re-askb">' + esc(m.text) + "</p>";
  if (m.help) {
    h += '<div class="re-help">' + ASK.HELP.map((x) => '<button type="button" class="re-mini" data-act="ex" data-i="' + i + '" data-ex="' +
      esc(L() === "en" ? x.exEn : x.exAr) + '">' + esc(L() === "en" ? x.en : x.ar) + "</button>").join("") + "</div>";
  }
  if (m.choices) {
    h += '<div class="re-help">' + m.choices.map((c) => '<button type="button" class="re-mini" data-act="pick" data-i="' + i + '" data-op="' +
      esc(c.op) + '">' + esc(L() === "en" ? c.label.en : c.label.ar) + "</button>").join("") + "</div>";
  }
  if (m.plan) h += askPlanHtml(m.plan, i);
  if (m.actions) {
    h += '<div class="re-help">' + m.actions.map((a) => '<button type="button" class="re-mini" data-act="' + a.act + '">' + esc(a.label) + "</button>").join("") + "</div>";
  }
  return h + "</div>";
}

function askPlanHtml(pl, i) {
  let h = '<div class="re-plan">';
  h += '<div class="re-plan__h"><b>' + esc(pl.title) + '</b><span class="mono">' + esc(pl.op) + "</span></div>";
  h += kv(T("الهدف", "Target"), '<span class="re-val" dir="ltr">' + esc(pl.target) + "</span>", false);
  if (pl.before !== null && pl.before !== undefined) h += kv(T("قبل", "Before"), '<span class="re-val">' + esc(pl.before) + "</span>", false);
  if (pl.after !== null && pl.after !== undefined) h += kv(T("بعد", "After"), '<span class="re-val">' + esc(pl.after) + "</span>", false);
  if (pl.notes && pl.notes.length) {
    h += '<ul class="re-plan__n">' + pl.notes.map((n) => "<li>" + esc(n) + "</li>").join("") + "</ul>";
  }
  if (pl.choices && pl.choices.length > 1) {
    h += '<label class="re-plan__sel">' + T("أنهي واحد", "Which one") + '<select id="asksel">' +
      pl.choices.map((c) => '<option value="' + esc(c.id) + '">' + esc(c.label) + "</option>").join("") + "</select></label>";
  }
  if (pl.needFile) {
    h += '<label class="re-plan__sel">' + T("اختار الصورة", "Choose the image") + '<input type="file" id="askfile" accept="' + esc(pl.needFile) + '"></label>';
  }
  h += '<div class="re-plan__b"><button type="button" class="ink" data-act="apply" data-i="' + i + '">' +
    T("نفّذ", "Do it") + '</button><button type="button" class="re-mini" data-act="drop" data-i="' + i + '">' +
    T("إلغاء", "Cancel") + "</button></div>";
  return h + "</div>";
}

async function renderAsk() {
  const el = $("pane-ask");
  if (!el) return;
  let h = '<div class="re-cov"><div class="re-covr"><span>' + T("إيه ده", "What this is") + "</span><p>" + ASK_LIMIT() + "</p></div></div>";
  h += '<div class="re-asklog" id="asklog">';
  if (!S.ask.log.length) {
    h += '<p class="re-note">' + T("اكتب اللي عايزه في التطبيق، بجملتك. جرّب واحدة من اللي تحت.",
      "Type what you want done to the app, in your own words. Try one of the lines below.") + "</p>";
  }
  S.ask.log.forEach((m, i) => { h += askMsgHtml(m, i); });
  if (S.ask.busy) h += '<div class="re-askm desk"><p class="re-askb dim">' + T("شغال على الملف…", "Working on the file…") + "</p></div>";
  h += "</div>";
  h += '<div class="re-askin"><textarea id="askin" rows="2" dir="auto" placeholder="' +
    esc(T("مثلاً: شيل إذن الكاميرا", "e.g. remove the camera permission")) + '"></textarea>' +
    '<button type="button" class="ink" id="asksend">' + T("نفّذ", "Send") + "</button></div>";
  h += '<div class="re-help re-askex">' + ASK_EXAMPLES.map((x) => '<button type="button" class="re-mini" data-act="ex" data-ex="' +
    esc(L() === "en" ? x.en : x.ar) + '">' + esc(L() === "en" ? x.en : x.ar) + "</button>").join("") + "</div>";
  el.innerHTML = h;
  const send = $("asksend");
  if (send) send.addEventListener("click", askSubmit);
  const box = $("askin");
  if (box) {
    box.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" && !ev.shiftKey) { ev.preventDefault(); askSubmit(); }
    });
    if (S.ask.draft) box.value = S.ask.draft;
    box.focus();
  }
  el.querySelectorAll("[data-act]").forEach((b) => b.addEventListener("click", () => askAction(b)));
  const log = $("asklog");
  if (log) log.scrollTop = log.scrollHeight;
}

async function askAction(b) {
  const act = b.dataset.act;
  if (act === "ex") { const box = $("askin"); if (box) { box.value = b.dataset.ex; box.focus(); } return; }
  if (act === "edits") { S.tab = "edits"; renderTabs(); await renderPane(); return; }
  if (act === "apk") { S.tab = "apk"; renderTabs(); await renderPane(); return; }
  if (act === "rebuild") { await apkRepack(); return; }
  const i = parseInt(b.dataset.i, 10);
  const m = S.ask.log[i];
  if (!m) return;
  if (act === "drop") { m.plan = null; m.text = T("تمام، لغيت الطلب.", "Fine, request dropped."); await renderAsk(); return; }
  if (act === "apply" && m.plan) S.ask.log.splice(i, 1);
  if (act === "pick") {
    const ch = (m.choices || []).find((c) => c.op === b.dataset.op);
    if (!ch) return;
    m.choices = null;
    m.text = T("ماشي، ", "Okay, ") + (L() === "en" ? ch.label.en : ch.label.ar);
    await askBuild({ op: ch.op, params: ch.params }, true);
    return;
  }
  if (act === "apply") {
    const pl = m.plan;
    if (!pl || S.ask.busy) return;
    let sel = null;
    const s = $("asksel");
    if (s) sel = s.value;
    let file = null;
    const fi = $("askfile");
    if (pl.needFile) {
      if (!fi || !fi.files.length) { flash(T("اختار الصورة الأول.", "Choose the image first."), true); return; }
      file = fi.files[0];
    }
    S.ask.busy = true;
    await renderAsk();
    let res = null;
    try { res = await pl.run(sel, file); } catch (e) { res = { ok: false, text: T("التنفيذ وقع: ", "The apply failed: ") + (e && e.message ? e.message : String(e)) }; }
    S.ask.busy = false;
    askSay({ text: res.text, actions: res.actions || [{ act: "edits", label: T("شوف التعديلات", "See the edits") }] });
    await renderAsk();
    return;
  }
}

async function askSubmit() {
  const box = $("askin");
  const text = ((box && box.value) || "").trim();
  if (!text || S.ask.busy) return;
  S.ask.draft = "";
  S.ask.log.push({ who: "me", text });
  await renderAsk();
  await askRoute(text);
  await renderAsk();
}

async function askRoute(text) {
  const it = ASK.parse(text);
  if (it.kind === "unknown") {
    askSay({
      text: T("مش فاهمة الجملة دي، ومش هخترع حاجة. دي الحاجات اللي بتفهمها — دوس على واحدة تشوف شكلها:",
        "I did not get that sentence, and I will not invent something. These are the things it understands - tap one to see the shape of it:"),
      help: true,
    });
    return;
  }
  if (it.kind === "answer") { askSay({ text: await askAnswer(it.question) }); return; }
  if (it.kind === "ambiguous") {
    askSay({ text: T("الجملة دي تنفع لحاجتين. أنهي واحدة؟", "That sentence fits two different things. Which one?"), choices: it.choices });
    return;
  }
  await askBuild(it);
}

async function askBuild(it, quiet) {
  if (!quiet) { /* the user line is already in the log */ }
  S.ask.busy = true;
  await renderAsk();
  let out = null;
  try { out = await askPlan(it.op, it.params || {}); }
  catch (e) { out = { text: T("حصل خطأ وأنا بجهّز الطلب: ", "Something broke while preparing that: ") + (e && e.message ? e.message : String(e)) }; }
  S.ask.busy = false;
  if (!out) return;
  if (out.plan) askSay({ plan: out.plan });
  else askSay({ text: out.text });
}

/* ---- the plan builders: every one either returns a plan card or says why not ---- */

const askEntry = (n) => (S.apk ? S.apk.entries.find((e) => e.name === n) : null);
const needApk = () => (S.format !== "apk"
  ? T("العملية دي بتتطبّق على APK. الملف اللي فاتحه مش APK.", "That operation applies to an APK. The file open now is not an APK.")
  : !S.apk ? T("الأرشيف لسه بيتقرا. ثانية واحدة.", "The archive is still being read. One second.") : null);

function askNotesApk(entry, next) {
  const out = [];
  const fits = entry && entry.stored && (!next || next.length === entry.usize);
  if (fits) out.push(T("المدخل مخزّن مش مضغوط، والتعديل بيقعد في نفس المساحة والـ CRC بيتصلّح.",
    "The entry is stored, not deflated, and the change fits the same space, so the CRC is fixed in place."));
  else out.push(T("التعديل بيكبّر المدخل أو المدخل مضغوط، فالأرشيف بيتعاد بناؤه كامل (زرار «أعد بناء الـ APK» في تاب APK).",
    "The change grows the entry, or the entry is deflated, so the whole archive gets rebuilt (the rebuild button in the APK tab)."));
  out.push(T("أي تعديل في APK بيكسر التوقيع: لازم توقّعه تاني قبل ما الموبايل يركّبه — مساعد توقيع الـ APK على الرف.",
    "Any change to an APK breaks its signature: it has to be signed again before a phone installs it - the signing helper is on the shelf."));
  return out;
}

/* one zip entry changed: in place when it fits, queued for the rebuild when not */
async function askPatchEntry(entry, bytes, label) {
  const orig = await apkEntryBytes(entry);
  if (bytes.length === orig.length && entry.stored) {
    const ok = await apkPatchEntry(entry, 0, bytes, label);
    if (ok) return { ok: true, rebuilt: false };
  }
  const before = new Uint8Array(orig);
  apkCache.set(entry.name, bytes);
  if (!S.apkPending) S.apkPending = [];
  S.apkPending = S.apkPending.filter((x) => x.entry.name !== entry.name);
  S.apkPending.push({ entry, content: bytes, label, oldSize: orig.length });
  S.edits.push({
    kind: "struct", label, mode: "apk", entryName: entry.name, snapshot: before,
    detail: T(entry.name + " · " + fmtSize(orig.length) + " → " + fmtSize(bytes.length) + " · محتاج إعادة بناء وتوقيع",
      entry.name + " · " + fmtSize(orig.length) + " -> " + fmtSize(bytes.length) + " · needs a rebuild and a signature"),
    at: Date.now(), undone: false, beforeSize: orig.length, afterSize: bytes.length,
  });
  await refreshApkState();
  renderFileBar();
  return { ok: true, rebuilt: true };
}

async function refreshApkState() {
  if (!S.apk) return;
  const m = askEntry("AndroidManifest.xml");
  if (m) {
    try {
      const p = APK.parseAxml(await apkEntryBytes(m));
      if (p) { S.apk.manifest = p; S.apk.manifestXml = p.xml; }
    } catch (e) { /* an unreadable manifest shows up as one */ }
  }
  const a = askEntry("resources.arsc");
  if (a) { try { S.apk.arsc = APK.parseArscStrings(await apkEntryBytes(a)); } catch (e) { S.apk.arsc = null; } }
  hashPass().catch(() => {});
}

function askDone(label, rebuilt) {
  return {
    ok: true,
    text: rebuilt
      ? T(label + " · اتجهّز. الأرشيف محتاج إعادة بناء: زرار «أعد بناء الـ APK» بينزّل الملف الجديد، وبعدها وقّعه.",
        label + " · ready. The archive needs a rebuild: the rebuild button saves the new file, then sign it.")
      : T(label + " · اتطبّق في نفس المساحة، والـ CRC اتصلّح، والتعديل في ليستة التعديل.",
        label + " · applied in the same space, the CRC is fixed, and the change is in the edits log."),
    actions: rebuilt
      ? [{ act: "rebuild", label: T("أعد بناء الـ APK", "Rebuild the APK") }, { act: "edits", label: T("شوف التعديلات", "See the edits") }]
      : [{ act: "edits", label: T("شوف التعديلات", "See the edits") }],
  };
}

/* PE: the version block inside the resources */
async function peVersionNow() {
  const res = await ensureRes();
  if (!res) return null;
  const vl = RES.versionLeaf(res);
  if (!vl) return null;
  const vm = RES.versionModel(RES.parseVersion(vl.bytes));
  if (!vm || !vm.tables.length) return null;
  const get = (k) => {
    for (const t of vm.tables) { const s = t.strings.find((x) => x.key === k); if (s) return s.value; }
    return "";
  };
  return { vm, get };
}

async function peSetVersion(pairs, fixed) {
  await materialize();
  const parsed = parseAny(S.work, S.work.length);
  const res = RES.parseResources(S.work, parsed.info);
  if (!res) return { error: T("الملف ده مفيش فيه دليل موارد.", "This file has no resource directory.") };
  const leaves = RES.leavesOf(res);
  const vl = leaves.find((l) => l.path[0] === RES.RT.VERSION);
  if (!vl) return { error: T("مفيش بلوك معلومات نسخة في الملف.", "There is no version block in this file.") };
  const vm = RES.versionModel(RES.parseVersion(vl.bytes));
  let changed = 0;
  vm.tables.forEach((t) => {
    Object.keys(pairs).forEach((k) => {
      const cur = t.strings.find((s) => s.key === k);
      if (cur) { if (cur.value !== pairs[k]) { cur.value = pairs[k]; changed++; } }
      else if (pairs[k] !== "") { t.strings.push({ key: k, value: pairs[k] }); changed++; }
    });
  });
  if (fixed) {
    if (vm.fixed.fileVersion.join(".") !== fixed.join(".") || vm.fixed.productVersion.join(".") !== fixed.join(".")) changed++;
    vm.fixed.fileVersion = fixed;
    vm.fixed.productVersion = fixed;
  }
  if (!changed) return { error: T("مفيش حاجة اتغيّرت.", "Nothing changed.") };
  vl.bytes = RES.buildVersion(vm);
  const out = RES.writeResources(S.work, parsed.info, leaves);
  if (out.error) return { error: T("الموارد مش هتتبني: مفيش مكان كفاية.", "The resources cannot be rebuilt: no room.") };
  await commitStructural(
    T("معلومات النسخة", "Version info changed"),
    T(changed + " حقل · " + (out.mode === "inplace" ? "في نفس المساحة" : "سكشن موارد جديد") + " · الملف " + fmtSize(out.bytes.length),
      changed + " fields · " + (out.mode === "inplace" ? "in place" : "new resource section") + " · file " + fmtSize(out.bytes.length)),
    out
  );
  return { ok: true };
}

async function askPlanAppName(p) {
  const value = String(p.value || "").trim();
  if (!value) return { text: T("الاسم الجديد إيه؟ اكتب مثلاً: غيّر اسم التطبيق لـ برنامجي", "What is the new name? Write something like: change the app name to MyApp") };
  if (S.format === "apk") {
    const bad = needApk(); if (bad) return { text: bad };
    const ent = S.apk.manifestEntry;
    if (!ent) return { text: T("مفيش AndroidManifest.xml في الأرشيف.", "There is no AndroidManifest.xml in the archive.") };
    const scan = ASK.axmlScan(await apkEntryBytes(ent));
    const app = scan && ASK.axmlFind(scan, "application")[0];
    const attr = app && ASK.axmlAttr(scan, app, "label");
    if (!attr) return { text: T("المانيفست مفيش فيه اسم تطبيق (application/@android:label).", "The manifest has no application label.") };
    if (attr.type === 1) {
      const arscE = askEntry("resources.arsc");
      if (!arscE) return { text: T("الاسم محوّل لمورد في resources.arsc، والأرشيف ده مفيش فيه resources.arsc.", "The name points at a resource in resources.arsc, and this archive has none.") };
      const arsc = await apkEntryBytes(arscE);
      const hit = ASK.arscResolve(arsc, attr.data);
      if (!hit || hit.stringIndex < 0) return { text: T("مش لاقي النص اللي الاسم بيشاور عليه في الموارد.", "Could not find the string the label points at in the resources.") };
      const cur = ASK.arscScan(arsc).strings[hit.stringIndex] || "";
      const next = ASK.arscSetStrings(arsc, [[hit.stringIndex, value]]);
      return { plan: {
        op: "app_name",
        title: T("تغيير اسم التطبيق", "Change the app name"),
        target: "resources.arsc · string pool #" + hit.stringIndex + " ← application/@android:label",
        before: cur, after: value,
        notes: askNotesApk(arscE, next),
        run: async () => {
          if (!next) return { ok: false, text: T("مقدرتش أعيد بناء جدول نصوص الموارد.", "Could not rebuild the resources string pool.") };
          const r = await askPatchEntry(arscE, next, T("اسم التطبيق: ", "app name: ") + cur + " → " + value);
          return askDone(T("اسم التطبيق بقى ", "App name is now ") + value, r.rebuilt);
        },
      } };
    }
    const idx = attr.rawIdx !== 0xffffffff ? attr.rawIdx : attr.data;
    const cur = scan.strings[idx] || "";
    const next = ASK.axmlSetStrings(await apkEntryBytes(ent), [[idx, value]]);
    return { plan: {
      op: "app_name",
      title: T("تغيير اسم التطبيق", "Change the app name"),
      target: "AndroidManifest.xml · application/@android:label · string #" + idx,
      before: cur, after: value,
      notes: askNotesApk(ent, next),
      run: async () => {
        if (!next) return { ok: false, text: T("مقدرتش أعيد بناء جدول نصوص المانيفست.", "Could not rebuild the manifest string pool.") };
        const r = await askPatchEntry(ent, next, T("اسم التطبيق: ", "app name: ") + cur + " → " + value);
        return askDone(T("اسم التطبيق بقى ", "App name is now ") + value, r.rebuilt);
      },
    } };
  }
  if (S.format === "pe") {
    const now = await peVersionNow();
    const cur = now ? now.get("FileDescription") : "";
    return { plan: {
      op: "app_name",
      title: T("تغيير اسم التطبيق (وصف الملف)", "Change the app name (file description)"),
      target: "PE · version info · FileDescription + ProductName",
      before: cur || "—", after: value,
      notes: [T("ده الاسم اللي ويندوز بيعرضه في خصائص الملف وفي شريط المهام.",
        "This is the name Windows shows in the file properties and the taskbar.")],
      run: async () => {
        const r = await peSetVersion({ FileDescription: value, ProductName: value });
        if (r.error) return { ok: false, text: r.error };
        return askDone(T("اسم التطبيق بقى ", "App name is now ") + value, false);
      },
    } };
  }
  return { text: T("تغيير الاسم شغال على APK (اسم التطبيق) وعلى PE (وصف الملف). الملف ده مش واحد منهم.",
    "Changing the name works on an APK (the app name) and on a PE (the file description). This file is neither.") };
}

async function askPlanVersion(p, code) {
  if (S.format === "apk") {
    const bad = needApk(); if (bad) return { text: bad };
    const ent = S.apk.manifestEntry;
    const scan = ent && ASK.axmlScan(await apkEntryBytes(ent));
    const mf = scan && ASK.axmlFind(scan, "manifest")[0];
    const attr = mf && ASK.axmlAttr(scan, mf, code ? "versionCode" : "versionName");
    if (!attr) return { text: T("المانيفست مفيش فيه " + (code ? "versionCode" : "versionName") + ".", "The manifest has no " + (code ? "versionCode" : "versionName") + ".") };
    if (code) {
      const val = parseInt(p.value, 10);
      if (!(val >= 0)) return { text: T("كود النسخة لازم يكون رقم صحيح. اكتب مثلاً: غير كود النسخة ل 42", "The version code has to be a whole number. Write something like: set the version code to 42") };
      return { plan: {
        op: "version_code",
        title: T("تغيير كود النسخة", "Change the version code"),
        target: "AndroidManifest.xml · manifest/@android:versionCode · 4 bytes at 0x" + hex(attr.off + 16, 6),
        before: String(attr.data), after: String(val),
        notes: askNotesApk(ent),
        run: async () => {
          const now = await apkEntryBytes(ent);
          const s2 = ASK.axmlScan(now);
          const a2 = ASK.axmlAttr(s2, ASK.axmlFind(s2, "manifest")[0], "versionCode");
          const next = ASK.axmlSetAttrInt(now, a2, val);
          const r = await askPatchEntry(ent, next, T("كود النسخة: ", "version code: ") + attr.data + " → " + val);
          return askDone(T("كود النسخة بقى ", "Version code is now ") + val, r.rebuilt);
        },
      } };
    }
    const value = String(p.value || "").trim();
    if (!value) return { text: T("النسخة تبقى كام؟ اكتب مثلاً: خلي النسخة 2.4.1", "What should the version be? Write something like: set the version to 2.4.1") };
    const idx = attr.rawIdx !== 0xffffffff ? attr.rawIdx : attr.data;
    const cur = scan.strings[idx] || "";
    const next = ASK.axmlSetStrings(await apkEntryBytes(ent), [[idx, value]]);
    return { plan: {
      op: "version_name",
      title: T("تغيير اسم النسخة", "Change the version name"),
      target: "AndroidManifest.xml · manifest/@android:versionName · string #" + idx,
      before: cur, after: value,
      notes: askNotesApk(ent, next),
      run: async () => {
        if (!next) return { ok: false, text: T("مقدرتش أعيد بناء جدول نصوص المانيفست.", "Could not rebuild the manifest string pool.") };
        const r = await askPatchEntry(ent, next, T("اسم النسخة: ", "version name: ") + cur + " → " + value);
        return askDone(T("اسم النسخة بقى ", "Version name is now ") + value, r.rebuilt);
      },
    } };
  }
  if (S.format === "pe") {
    const now = await peVersionNow();
    if (!now) return { text: T("مفيش بلوك معلومات نسخة في الملف ده.", "This file has no version block.") };
    const key = code ? "FileVersion" : "ProductVersion";
    const cur = now.get(key) || "";
    const value = String(p.value || "").trim();
    if (!value) return { text: T("النسخة تبقى كام؟", "What should the version be?") };
    const nums = value.split(".").map((x) => parseInt(x, 10) || 0).concat([0, 0, 0, 0]).slice(0, 4);
    return { plan: {
      op: code ? "version_code" : "version_name",
      title: code ? T("تغيير رقم النسخة", "Change the file version") : T("تغيير نسخة المنتج", "Change the product version"),
      target: "PE · version info · " + key + (code ? " + the four fixed numbers" : ""),
      before: cur || "—", after: value,
      notes: [T("بيتغيّر النص اللي ويندوز بيعرضه، ولو طلبت الكود بيتغيّر معاه الأربع أرقام الثابتة.",
        "The text Windows shows changes; asking for the code also sets the four fixed numbers.")],
      run: async () => {
        const r = await peSetVersion({ FileVersion: value, ProductVersion: value }, code ? nums : null);
        if (r.error) return { ok: false, text: r.error };
        return askDone(T("النسخة بقت ", "Version is now ") + value, false);
      },
    } };
  }
  return { text: T("النسخة بتتغيّر في APK وفي PE. الملف ده مش واحد منهم.", "Versions change on an APK and on a PE. This file is neither.") };
}

async function askPlanPerm(p) {
  const bad = needApk(); if (bad) return { text: bad };
  const ent = S.apk.manifestEntry;
  if (!ent) return { text: T("مفيش AndroidManifest.xml في الأرشيف.", "There is no AndroidManifest.xml in the archive.") };
  const scan = ASK.axmlScan(await apkEntryBytes(ent));
  const els = scan ? ASK.axmlFind(scan, "uses-permission").concat(ASK.axmlFind(scan, "uses-permission-sdk-23")) : [];
  const list = els.map((el) => {
    const a = ASK.axmlAttr(scan, el, "name");
    const nm = a && a.rawIdx !== 0xffffffff ? scan.strings[a.rawIdx] : a ? scan.strings[a.data] : "";
    return { el, name: nm || "" };
  }).filter((x) => x.name);
  if (!list.length) return { text: T("المانيفست ده مش بيطلب أي إذن.", "This manifest asks for no permissions.") };
  let picked = list;
  if (!p.all) {
    const q = String(p.target || "").toLowerCase().replace(/[^a-z0-9]/g, "");
    const tag = String(p.tag || "").toUpperCase();
    picked = list.filter((x) => {
      const flat = x.name.toLowerCase().replace(/[^a-z0-9]/g, "");
      return (q && flat.indexOf(q) >= 0) || (tag && x.name.toUpperCase().indexOf(tag) >= 0);
    });
    if (!picked.length) {
      return { text: T("المانيفست مفيش فيه إذن بالاسم ده. اللي فيه: " + list.slice(0, 10).map((x) => x.name).join("، "),
        "The manifest has no permission by that name. It has: " + list.slice(0, 10).map((x) => x.name).join(", ")) };
    }
  }
  const names = picked.map((x) => x.name);
  return { plan: {
    op: "perm_remove",
    title: T("شيل " + names.length + " إذن من المانيفست", "Remove " + names.length + " permission(s) from the manifest"),
    target: "AndroidManifest.xml · uses-permission × " + names.length,
    before: names.join("، "),
    after: T("مش موجود", "gone"),
    notes: askNotesApk(ent),
    choices: names.length > 1 ? names.map((n) => ({ id: n, label: n })) : null,
    run: async (sel) => {
      const keep = sel ? picked.filter((x) => x.name === sel) : picked;
      let bytes = await apkEntryBytes(ent);
      let dropped = 0;
      for (const it of keep) {
        const s2 = ASK.axmlScan(bytes);
        const again = s2 ? ASK.axmlFind(s2, "uses-permission").concat(ASK.axmlFind(s2, "uses-permission-sdk-23")) : [];
        const hit = again.find((el) => {
          const a = ASK.axmlAttr(s2, el, "name");
          const nm = a && a.rawIdx !== 0xffffffff ? s2.strings[a.rawIdx] : a ? s2.strings[a.data] : "";
          return nm === it.name;
        });
        if (!hit) continue;
        const next = ASK.axmlDropElement(bytes, hit);
        if (!next) break;
        bytes = next;
        dropped++;
      }
      if (!dropped) return { ok: false, text: T("مقدرتش أشيل الإذن من المانيفست.", "Could not drop that permission from the manifest.") };
      const r = await askPatchEntry(ent, bytes, T("شيل إذن: ", "permission removed: ") + keep.map((x) => x.name).join(", "));
      return askDone(T("اتشال " + dropped + " إذن", "Removed " + dropped + " permission(s)"), r.rebuilt);
    },
  } };
}

async function askPlanReplace(p) {
  const from = String(p.from || "");
  const to = String(p.to || "");
  if (!from) return { text: T("الكلمة القديمة إيه؟ اكتب مثلاً: بدّل كلمة trial بكلمة full", "What is the old word? Write something like: replace trial with full") };
  if (!to) return { text: T("تبقى إيه؟ اكتب مثلاً: بدّل كلمة trial بكلمة full", "What should it become? Write something like: replace trial with full") };
  const hits = [];
  const add = (where, index, text, entry) => { if (text && text.toLowerCase().indexOf(from.toLowerCase()) >= 0) hits.push({ where, index, text, entry }); };

  if (S.format === "apk") {
    const bad = needApk(); if (bad) return { text: bad };
    const mE = S.apk.manifestEntry;
    if (mE) {
      const scan = ASK.axmlScan(await apkEntryBytes(mE));
      if (scan) scan.strings.forEach((t, i) => add("manifest", i, t, mE));
    }
    const aE = askEntry("resources.arsc");
    if (aE) {
      const scan = ASK.arscScan(await apkEntryBytes(aE));
      if (scan && scan.pool) scan.pool.strings.forEach((t, i) => add("arsc", i, t, aE));
    }
    const dE = S.apk.dex.length ? S.apk.dex[0].entry : null;
    if (dE) {
      const dex = APK.parseDex(await apkEntryBytes(dE));
      if (dex) dex.strings.forEach((t, i) => add("dex", i, t, dE));
    }
  } else if (S.format === "pe" || S.format === "elf") {
    if (!S.strings.length) return { text: T("لسه بجمع نصوص الملف. جرّب تاني بعد ثانية.", "The strings are still being collected. Try again in a second.") };
    if (to.length > from.length) {
      return { text: T("النص الجديد أطول من القديم (" + to.length + " حرف مقابل " + from.length + "). البرنامج بيقرا النص من عنوان ثابت، فمينفعش يطول — استخدم كلمة بنفس الطول أو أقصر.",
        "The new text is longer than the old one (" + to.length + " characters against " + from.length + "). The program reads that text from a fixed address, so it cannot grow - use a word of the same length or shorter.") };
    }
    S.strings.forEach((s) => { if (s.text.toLowerCase().indexOf(from.toLowerCase()) >= 0) hits.push({ where: "file", offset: s.offset, text: s.text, kind: s.kind }); });
  } else {
    return { text: T("الملف ده مش PE ولا APK، فمفيش نصوص أبدّلها فيه.", "This file is neither a PE nor an APK, so there are no strings to replace.") };
  }

  if (!hits.length) return { text: T("مش لاقي \"" + from + "\" في نصوص الملف. جرّب كلمة أقصر أو من غير حروف كبيرة.",
    "I cannot find \"" + from + "\" in the file's strings. Try a shorter word or all lowercase.") };
  const tooLong = hits.filter((h) => h.where === "dex" && to.length > h.text.length);
  const ok = hits.filter((h) => !(h.where === "dex" && to.length > h.text.length));
  if (!ok.length) return { text: T("النص الجديد أطول من القديم، والنص في classes.dex مينفعش يطول — بيقعد في نفس مكانه.",
    "The new text is longer than the old one, and a string in classes.dex cannot grow - it keeps its slot.") };

  const whereName = (w) => (w === "manifest" ? "AndroidManifest.xml" : w === "arsc" ? "resources.arsc" : w === "dex" ? "classes.dex" : T("نص الملف", "the file"));
  const groups = {};
  ok.forEach((h) => { (groups[h.where] = groups[h.where] || []).push(h); });

  return { plan: {
    op: "string_replace",
    title: T("تبديل نص", "Replace a string"),
    target: Object.keys(groups).map((w) => whereName(w) + " ×" + groups[w].length).join(" · "),
    before: hits.slice(0, 3).map((h) => h.text.slice(0, 60)).join(" | ") + (hits.length > 3 ? " …" : ""),
    after: to,
    notes: [
      T(hits.length + " موضع في الملف. الباقي زي ما هو.", hits.length + " place(s) in the file. The rest stays as it is."),
    ].concat(tooLong.length ? [T(tooLong.length + " موضع في classes.dex مش هيتغيّر لأن النص الجديد أطول من القديم.",
      tooLong.length + " place(s) in classes.dex stay as they are because the new text is longer.")] : [])
      .concat(S.format === "apk" ? askNotesApk(Object.values(groups)[0][0].entry) : []),
    run: async () => {
      const done = [];
      for (const w of Object.keys(groups)) {
        const list = groups[w];
        if (w === "file") {
          for (const h of list) {
            const span = h.text.length * (h.kind === "utf16" ? 2 : 1);
            const before = Array.from(await readAt(h.offset, span));
            const enc2 = [];
            for (let i = 0; i < to.length; i++) { enc2.push(to.charCodeAt(i)); if (h.kind === "utf16") enc2.push(0); }
            const after = enc2.concat(new Array(Math.max(0, span - enc2.length)).fill(0));
            writeBytes(h.offset, Uint8Array.from(after), Uint8Array.from(before));
            S.edits.push({ offset: h.offset, before, after, at: Date.now(), undone: false });
          }
          done.push(T("نص الملف: " + list.length, "file strings: " + list.length));
        } else if (w === "manifest" || w === "arsc") {
          const ent = list[0].entry;
          const now = await apkEntryBytes(ent);
          const changes = list.map((h) => [h.index, h.text.split(from).join(to)]);
          const next = w === "manifest" ? ASK.axmlSetStrings(now, changes) : ASK.arscSetStrings(now, changes);
          if (!next) continue;
          const r = await askPatchEntry(ent, next, T("تبديل نص في ", "string replaced in ") + whereName(w) + " (" + list.length + ")");
          done.push(whereName(w) + ": " + list.length);
          if (r.rebuilt) done.push(T("محتاج إعادة بناء", "needs a rebuild"));
        } else if (w === "dex") {
          const ent = list[0].entry;
          let now = await apkEntryBytes(ent);
          let n = 0;
          for (const h of list) {
            const r = ASK.dexSetString(now, h.index, h.text.split(from).join(to));
            if (r && r.bytes) { now = r.bytes; n++; }
          }
          if (!n) continue;
          const r2 = await askPatchEntry(ent, ASK.dexFixHeader(now), T("تبديل نص في classes.dex (" + n + ")"));
          done.push("classes.dex: " + n);
          if (r2.rebuilt) done.push(T("محتاج إعادة بناء", "needs a rebuild"));
        }
      }
      const needsRebuild = (S.apkPending || []).length > 0;
      await refreshDerived(true);
      return askDone(T("النص اتغيّر: ", "String changed: ") + from + " → " + to + " · " + done.join(" · "), needsRebuild && S.format === "apk");
    },
  } };
}

async function askPlanGate(p) {
  if (S.format !== "pe" && S.format !== "elf") return { text: T("شرط الترخيص بيتقرا من كود PE أو ELF. الملف ده مش منهم — كود APK في classes.dex، شوفه في تاب APK.",
    "The licence check is read from PE or ELF code. This file is neither - an APK's code is in classes.dex, see the APK tab.") };
  const out = await sweepCode(GATE_SCOPES[1].bytes, (pr) => setBusy(T("بمسح الكود", "Sweeping the code"), pr.frac, fmtSize(pr.bytesRead)));
  clearBusy();
  S.gate = { hits: out.hits, ctxs: out.ctxs, insCount: out.insCount, bytesRead: out.bytesRead, skipped: out.skipped, total: out.total, forBytes: totalSize() };
  if (!out.hits.length) return { text: T("مفيش نص عن الترخيص أو التجربة أو التفعيل في الملف ده. مفيش حاجة أقلبها.",
    "There is no licensing, trial or activation text in this file. There is nothing to flip.") };
  /* a branch near "licence" or "serial" is a better guess than one near
     "demo" or "nag", so the words are ranked before the first is taken */
  const RANK = ["licen", "serial", "activat", "expir", "registrat", "subscri", "trial", "evaluat", "days left",
    "purchase", "upgrade", "unlock", "grace", "demo", "nag"];
  const rank = (w) => { const k = RANK.indexOf(w); return k < 0 ? RANK.length : k; };
  let best = null;
  let bestScore = 99;
  for (const c of out.ctxs) {
    const w = decisionWindow(c.ins, c.refIdx);
    if (w.jccIdx < 0) continue;
    const j = c.ins[w.jccIdx];
    const info = jccInfo(j);
    if (!info || !info.invertible) continue;
    const h = out.hits.find((x) => x.va === c.va) || out.hits.find((x) => Math.abs(x.va - c.va) < 8);
    const sc = h ? rank(h.word) : RANK.length;
    if (sc < bestScore) { bestScore = sc; best = { ctx: c, win: w, j, hit: h }; }
    if (bestScore === 0) break;
  }
  if (!best) return { text: T("لقيت " + out.hits.length + " نص عن الترخيص، بس مفيش فرع قابل للقلب حواليهم في الكود اللي اتقرا. جرّب «كل الكود» من تاب الترخيص.",
    "Found " + out.hits.length + " licensing strings, but no branch around them that can be safely flipped in the code read. Try \"all code\" from the licensing tab.") };
  const off = offOfAddr(best.j.address);
  if (off < 0) return { text: T("مش لاقي بايتات الفرع ده في الملف.", "Those branch bytes are not in this file.") };
  const before = Array.from(await readAt(off, best.j.size));
  const hitText = (best.hit || out.hits[0]).text;
  const showVa = vaOfOffset(off) >= 0 ? vaOfOffset(off) : best.j.address;
  const mode = p.mode === "flip" ? "flip" : "nop";
  const after = mode === "nop" ? before.map(() => 0x90) : (() => {
    const a = before.slice();
    if (a.length === 2) a[0] = a[0] ^ 1; else a[1] = a[1] ^ 1;
    return a;
  })();
  return { plan: {
    op: "gate_flip",
    title: mode === "nop" ? T("شيل الفرع اللي بياخد قرار الترخيص", "Remove the branch that makes the licence decision")
      : T("اقلب الفرع اللي بياخد قرار الترخيص", "Flip the branch that makes the licence decision"),
    target: T("عنوان ", "address ") + "0x" + hex(showVa, 8) + T(" · ملف 0x", " · file 0x") + hex(off, 6) +
      " · النص: " + hitText.slice(0, 40),
    before: best.j.mnemonic + " " + (best.j.opStr || "") + " · " + before.map(hex2).join(" "),
    after: (mode === "nop" ? "nop" : T("الفرع المعاكس", "the opposite branch")) + " · " + after.map(hex2).join(" "),
    notes: [
      T("ده الفرع اللي الكود بيوصل بيه لقرار الترخيص بعد ما يقارن. انت اللي بتقلبه، والصفحة بتقولك قبلها وبعدها.",
        "This is the branch the code reaches the licence decision through after the comparison. You flip it, and the page shows you the before and the after."),
      T("بعد التعديل: نزّل النسخة من تاب التعديل. لو الملف موقّع رقميًا، التوقيع بيتكسر.",
        "After the change: download the copy from the edits tab. If the file is digitally signed, the signature breaks."),
    ],
    run: async () => {
      writeBytes(off, Uint8Array.from(after), Uint8Array.from(before));
      S.edits.push({ offset: off, before, after: after.slice(), at: Date.now(), undone: false });
      S.gatePrev = null;
      S.gate = null;
      await refreshDerived(false);
      return askDone(T("الفرع اتغيّر عند 0x", "The branch changed at 0x") + hex(showVa, 8), false);
    },
  } };
}

async function askPlanIcon(p) {
  if (S.format === "apk") {
    const bad = needApk(); if (bad) return { text: bad };
    const scan = ASK.axmlScan(await apkEntryBytes(S.apk.manifestEntry));
    const app = scan && ASK.axmlFind(scan, "application")[0];
    const attr = app && ASK.axmlAttr(scan, app, "icon");
    if (!attr) return { text: T("المانيفست مفيش فيه أيقونة (application/@android:icon).", "The manifest has no application icon.") };
    let path = "";
    if (attr.type === 3) path = scan.strings[attr.rawIdx !== 0xffffffff ? attr.rawIdx : attr.data] || "";
    else if (attr.type === 1) {
      const arscE = askEntry("resources.arsc");
      if (arscE) {
        const hit = ASK.arscResolve(await apkEntryBytes(arscE), attr.data);
        if (hit && hit.stringIndex >= 0) path = ASK.arscScan(await apkEntryBytes(arscE)).strings[hit.stringIndex] || "";
      }
    }
    if (!path) return { text: T("الأيقونة في المانيفست بتشاور على مورد مش قادر أوصل لاسم الملف بتاعه.",
      "The icon in the manifest points at a resource whose file name I cannot resolve.") };
    const base = path.split("/").pop();
    const targets = S.apk.entries.filter((e) => e.name === path ||
      (base && e.name.split("/").pop() === base && /^res\//.test(e.name))).filter((e) => /\.(png|webp|jpg)$/i.test(e.name));
    if (!targets.length) return { text: T("مش لاقي ملفات صورة للأيقونة جوه الأرشيف (الاسم: " + path + ").", "I cannot find the icon image files inside the archive (name: " + path + ").") };
    return { plan: {
      op: "icon",
      title: T("تغيير الأيقونة", "Change the icon"),
      target: targets.map((e) => e.name).slice(0, 6).join(" · ") + (targets.length > 6 ? " +" + (targets.length - 6) : ""),
      before: targets.length + T(" ملف", " files"),
      after: T("الصورة اللي هتختارها", "the image you pick"),
      needFile: ".png,.webp,.jpg",
      notes: [
        T("الصورة بتتحط في مكان الملفات دي بالظبط — نفس الأبعاد أفضل عشان الشكل ما يتبهدلش.",
          "The image goes exactly where those files are - the same dimensions keep it from looking wrong."),
        T("لو الصورة بحجم مختلف عن القديمة، الأرشيف بيتعاد بناؤه كامل (زرار «أعد بناء الـ APK»).",
          "If the image is a different size from the old one, the whole archive gets rebuilt (the rebuild button in the APK tab)."),
        T("أي تعديل في APK بيكسر التوقيع: لازم توقّعه تاني قبل ما الموبايل يركّبه — مساعد توقيع الـ APK على الرف.",
          "Any change to an APK breaks its signature: it has to be signed again before a phone installs it - the signing helper is on the shelf."),
      ],
      run: async (sel, file) => {
        if (!file) return { ok: false, text: T("مفيش صورة.", "No image.") };
        const bytes = new Uint8Array(await file.arrayBuffer());
        if (!ASK.pngSize(bytes)) return { ok: false, text: T("الملف ده مش PNG. اختار PNG.", "That file is not a PNG. Choose a PNG.") };
        let rebuilt = false;
        for (const e of targets) {
          const r = await askPatchEntry(e, bytes, T("أيقونة: ", "icon: ") + e.name);
          rebuilt = rebuilt || r.rebuilt;
        }
        return askDone(T("الأيقونة اتغيّرت في " + targets.length + " ملف", "The icon changed in " + targets.length + " file(s)"), rebuilt);
      },
    } };
  }
  if (S.format === "pe") {
    const res = await ensureRes();
    if (!res) return { text: T("الملف ده مفيش فيه موارد، فمفيش أيقونة.", "This file has no resources, so no icon.") };
    const groups = RES.iconGroups(res);
    if (!groups.length) return { text: T("مفيش أيقونة في موارد الملف.", "There is no icon in this file's resources.") };
    const g = groups[0];
    const sizes = g.images.map((i) => i.w + "×" + i.h).join(" · ");
    return { plan: {
      op: "icon",
      title: T("تغيير الأيقونة", "Change the icon"),
      target: T("PE · الموارد · أيقونة ID " + g.id + " (" + g.images.length + " مقاس: " + sizes + ")",
        "PE · resources · icon ID " + g.id + " (" + g.images.length + " sizes: " + sizes + ")"),
      before: T(g.images.length + " مقاس", g.images.length + " sizes"),
      after: T("الصورة اللي هتختارها", "the image you pick"),
      needFile: ".ico,.png",
      notes: [T("ICO بياخد مقاساته زي ما هي، وPNG بيتحوّل لأيقونة بمقاس واحد.",
        "An ICO keeps its sizes; a PNG becomes an icon with a single size.")],
      run: async (sel, file) => {
        if (!file) return { ok: false, text: T("مفيش صورة.", "No image.") };
        const bytes = new Uint8Array(await file.arrayBuffer());
        let images = null;
        if (ASK.isIco(bytes)) {
          const ico = RES.parseIco(bytes);
          if (ico) images = ico.images;
        } else {
          const png = ASK.pngSize(bytes);
          if (png) images = [{ w: png.w, h: png.h, colors: 0, planes: 1, bpp: 32, bytes }];
        }
        if (!images || !images.length) return { ok: false, text: T("مقدرتش أقرا الصورة دي كأيقونة. جرّب ICO أو PNG.", "I could not read that as an icon. Try an ICO or a PNG.") };
        await materialize();
        const parsed = parseAny(S.work, S.work.length);
        const res2 = RES.parseResources(S.work, parsed.info);
        const leaves = RES.leavesOf(res2);
        const used = leaves.filter((l) => l.path[0] === RES.RT.ICON).map((l) => l.path[1]);
        let nextId = (used.length ? Math.max.apply(null, used) : 0) + 1;
        const assigned = images.map((im, i) => ({ ...im, id: i < g.images.length ? g.images[i].id : nextId++ }));
        assigned.forEach((im) => {
          const key = [RES.RT.ICON, im.id, g.lang].join("/");
          const ex = leaves.find((l) => l.path.join("/") === key);
          if (ex) ex.bytes = im.bytes;
          else leaves.push({ path: [RES.RT.ICON, im.id, g.lang], codepage: 0, bytes: im.bytes });
        });
        const gl = leaves.find((l) => l.path.join("/") === g.path.join("/"));
        if (!gl) return { ok: false, text: T("مش لاقي مجموعة الأيقونة في الموارد.", "Could not find the icon group in the resources.") };
        gl.bytes = RES.buildGroup(assigned);
        const out = RES.writeResources(S.work, parsed.info, leaves);
        if (out.error) return { ok: false, text: resOutError(out) };
        await commitStructural(
          T("استبدال الأيقونة", "Icon replaced"),
          T("أيقونة " + assigned.length + " مقاس دخلت مكان أيقونة ID " + g.id + " · " + (out.mode === "inplace" ? "في نفس المساحة" : "سكشن موارد جديد") + " · الملف " + fmtSize(out.bytes.length),
            "Icon set of " + assigned.length + " sizes replaced group ID " + g.id + " · " + (out.mode === "inplace" ? "in place" : "new resource section") + " · file " + fmtSize(out.bytes.length)),
          out
        );
        return askDone(T("الأيقونة اتغيّرت", "The icon changed"), false);
      },
    } };
  }
  return { text: T("الأيقونة بتتغيّر في APK وفي PE. الملف ده مش واحد منهم.", "Icons change on an APK and on a PE. This file is neither.") };
}

function askArch() {
  const i = S.cur || S.info;
  if (S.format === "pe") return i && i.is64 ? "x64" : "x86";
  if (S.format === "elf") return i && i.machineName === "x86-64" ? "x64" : i && i.machineName === "ARM64" ? "arm64" : "x86";
  return "x86";
}

async function askPlanBytes(p, isNop) {
  if (S.format === "apk") return { text: T("بايتات الـAPK جوّه مدخلات مضغوطة، والعنوان اللي بتكتبه هنا مش عنوان ملف. nop لتعليمة Dalvik بيتعمل من تاب APK بالضغط على التعليمة نفسها.",
    "An APK's bytes live inside deflated entries, so an address typed here is not a file address. Nop'ing a Dalvik instruction is done from the APK tab by clicking the instruction.") };
  if (S.format !== "pe" && S.format !== "elf") return { text: T("العملية دي على ملف PE أو ELF.", "That one is for a PE or an ELF file.") };
  const addr = p.addr;
  if (addr === null || addr === undefined) return { text: T("العنوان إيه؟ اكتب مثلاً: اعمل nop عند 0x140001000", "Which address? Write something like: nop at 0x140001000") };
  const i = S.cur || S.info;
  let off = -1;
  if (i && i.imageBase && addr >= i.imageBase) off = offOfAddr(addr);
  if (off < 0 && addr < totalSize()) off = addr;
  if (off < 0 || off >= totalSize()) return { text: T("العنوان ده مش جوه الملف.", "That address is outside the file.") };

  if (isNop) {
    const engine = await import("./re/disasm.js");
    const buf = await readAt(off, 16);
    let r = null;
    try { r = await engine.disassemble(buf, { arch: askArch(), address: i && i.imageBase ? addr : off, offset: 0, count: 1, length: buf.length }); } catch (e) { r = null; }
    const ins = r && r.instructions && r.instructions[0];
    if (!ins) return { text: T("محرك التفكيك مقدرش يقرا تعليمة عند العنوان ده.", "The disassembler could not read an instruction at that address.") };
    const before = Array.from(buf.subarray(0, ins.size));
    const after = before.map(() => 0x90);
    return { plan: {
      op: "nop",
      title: T("nop على تعليمة", "nop an instruction"),
      target: "0x" + hex(i && i.imageBase && addr >= i.imageBase ? addr : ins.address, 8) + T(" · ملف 0x", " · file 0x") + hex(off, 6) + " · " + ins.mnemonic + " " + (ins.opStr || ""),
      before: before.map(hex2).join(" "), after: after.map(hex2).join(" "),
      notes: [T("التعليمة بتتمسح من الكود: الكود بيكمّل من اللي بعدها.", "The instruction is wiped: execution carries on with the next one.")],
      run: async () => {
        writeBytes(off, Uint8Array.from(after), Uint8Array.from(before));
        S.edits.push({ offset: off, before, after: after.slice(), at: Date.now(), undone: false });
        await refreshDerived(false);
        return askDone(T("التعليمة عند 0x", "The instruction at 0x") + hex(i && i.imageBase && addr >= i.imageBase ? addr : ins.address, 8) + T(" بقت nop", " is now nop"), false);
      },
    } };
  }
  const bytes = p.bytes;
  if (!bytes || !bytes.length) return { text: T("اكتب البايتات بالهيكس، مثلاً: اكتب 90 90 عند 0x1000", "Type the bytes in hex, e.g. write 90 90 at 0x1000") };
  if (off + bytes.length > totalSize()) return { text: T("التعديل بيعدّي آخر الملف.", "That write runs past the end of the file.") };
  const before = Array.from(await readAt(off, bytes.length));
  return { plan: {
    op: "patch_bytes",
    title: T("كتابة بايتات", "Write bytes"),
    target: T("ملف 0x", "file 0x") + hex(off, 6) + (i && i.imageBase && addr >= i.imageBase ? " · VA 0x" + hex(addr, 8) : ""),
    before: before.map(hex2).join(" "), after: bytes.map(hex2).join(" "),
    notes: [T("التعديل بيقعد في نفس الطول بالظبط، والباقي زي ما هو.", "The write keeps the exact length; everything else stays as it is.")],
    run: async () => {
      writeBytes(off, Uint8Array.from(bytes), Uint8Array.from(before));
      S.edits.push({ offset: off, before, after: bytes.slice(), at: Date.now(), undone: false });
      await refreshDerived(false);
      return askDone(T("البايتات اتكتبت عند 0x", "Bytes written at 0x") + hex(off, 6), false);
    },
  } };
}

async function askAnswer(q) {
  const size = totalSize();
  const i = S.cur || S.info;
  const apkMan = S.format === "apk" && S.apk ? S.apk.manifest : null;
  if (q === "perms") {
    if (apkMan) {
      if (!apkMan.permissions.length) return T("التطبيق ده مش بيطلب أي إذن.", "This app asks for no permissions.");
      return T("بيطلب " + apkMan.permissions.length + " إذن: ", "It asks for " + apkMan.permissions.length + " permissions: ") + apkMan.permissions.join("، ");
    }
    return T("الأذونات بتتقرا من مانيفست APK، والملف ده مش APK. اللي أقدر أقوله: " + (S.format === "pe" ? "ده " + i.kind + " بـ " + i.numSections + " سكشن." : "ملف خام."),
      "Permissions come from an APK manifest, and this file is not an APK. What I can tell you: " + (S.format === "pe" ? "it is " + i.kind + " with " + i.numSections + " sections." : "it is a raw file."));
  }
  if (q === "version") {
    if (apkMan) return T("النسخة " + (apkMan.versionName || "؟") + " · كود النسخة " + (apkMan.versionCode || "؟"), "Version " + (apkMan.versionName || "?") + " · version code " + (apkMan.versionCode || "?"));
    if (S.format === "pe") {
      const now = await peVersionNow();
      if (now) return T("معلومات النسخة: " + (now.get("FileVersion") || "؟") + " · " + (now.get("ProductName") || ""),
        "Version info: " + (now.get("FileVersion") || "?") + " · " + (now.get("ProductName") || ""));
    }
    return T("مفيش معلومات نسخة في الملف ده.", "There is no version information in this file.");
  }
  if (q === "size") {
    return fmtSize(size) + " · " + size.toLocaleString() + T(" بايت", " bytes") + (S.hash ? " · sha256 " + S.hash.sha256.slice(0, 16) + "…" : "");
  }
  if (q === "classes") {
    if (S.format !== "apk" || !S.apk) return T("الكلاسات بتتقرا من classes.dex في APK.", "Classes are read from an APK's classes.dex.");
    const cls = S.apk.dex.reduce((n, d) => n + d.classes.length, 0);
    const mth = S.apk.dex.reduce((n, d) => n + d.methods.length, 0);
    return T(cls.toLocaleString() + " كلاس و" + mth.toLocaleString() + " دالة في " + S.apk.dex.map((d) => d.name).join(" · "),
      cls.toLocaleString() + " classes and " + mth.toLocaleString() + " methods in " + S.apk.dex.map((d) => d.name).join(" · "));
  }
  if (q === "package") {
    if (apkMan) return "package: " + apkMan.package + " · " + T("المكوّنات: ", "components: ") + apkMan.components.length +
      T(" (" + apkMan.components.filter((c) => c.exported === "true").length + " مُصدَّر)", " (" + apkMan.components.filter((c) => c.exported === "true").length + " exported)");
    return T("اسم الحزمة بيتقرا من مانيفست APK.", "The package name comes from an APK manifest.");
  }
  if (q === "sign") {
    if (S.format !== "apk" || !S.apk) return T("التوقيع بيتقرا من APK.", "Signatures are read from an APK.");
    const v1 = S.apk.entries.filter((e) => /^META-INF\/.*\.(RSA|DSA|EC|SF)$/i.test(e.name)).map((e) => e.name);
    let v2 = false;
    try {
      const tail = await readAt(Math.max(0, size - 65536), Math.min(65536, size));
      const needle = "APK Sig Block 42";
      for (let k = 0; k + needle.length <= tail.length; k++) {
        let ok = true;
        for (let m = 0; m < needle.length; m++) if (tail[k + m] !== needle.charCodeAt(m)) { ok = false; break; }
        if (ok) { v2 = true; break; }
      }
    } catch (e) { v2 = false; }
    if (!v1.length && !v2) return T("الـ APK ده مش موقّع: مفيش توقيع v1 ولا v2.", "This APK is not signed: no v1 and no v2 signature.");
    return T("موقّع: " + (v1.length ? "v1 (" + v1.length + " ملف في META-INF)" : "من غير v1") + " · " + (v2 ? "v2 موجود" : "v2 مش موجود") +
      ". أي تعديل بيكسر التوقيع، فلازم توقّعه تاني بعد التعديل.",
      "Signed: " + (v1.length ? "v1 (" + v1.length + " files in META-INF)" : "no v1") + " · " + (v2 ? "v2 present" : "no v2") +
      ". Any change breaks the signature, so it has to be signed again after the edit.");
  }
  if (q === "contents") {
    if (S.format === "apk" && S.apk) {
      const dex = S.apk.dex.length, libs = S.apk.libs.length, res = S.apk.arsc ? S.apk.arsc.strings.length : 0;
      return T("الأرشيف فيه " + S.apk.entries.length + " مدخل · " + dex + " classes.dex · " + libs + " مكتبة .so · " + res + " نص في resources.arsc · مانيفست " + (apkMan ? "مقروء" : "مش مقروء"),
        "The archive has " + S.apk.entries.length + " entries · " + dex + " classes.dex · " + libs + " .so libraries · " + res + " resources.arsc strings · manifest " + (apkMan ? "readable" : "unreadable"));
    }
    if (S.format === "pe" || S.format === "elf") {
      return T(i.kind + " · " + i.numSections + " سكشن · نقطة الدخول 0x" + hex(i.entry, 8) + " · " + S.strings.length + " نص مقروء",
        i.kind + " · " + i.numSections + " sections · entry 0x" + hex(i.entry, 8) + " · " + S.strings.length + " readable strings");
    }
    return T("ملف خام: " + fmtSize(size) + "، مفيش ترويسة معروفة.", "A raw file: " + fmtSize(size) + ", no known header.");
  }
  /* what */
  const lines = [];
  if (S.format === "apk" && S.apk) {
    lines.push("APK · " + (apkMan ? apkMan.package + " · " + (apkMan.versionName || "?") : T("مانيفست مش مقروء", "manifest unreadable")));
    lines.push(T(S.apk.entries.length + " مدخل · " + S.apk.dex.reduce((n, d) => n + d.classes.length, 0) + " كلاس", S.apk.entries.length + " entries · " + S.apk.dex.reduce((n, d) => n + d.classes.length, 0) + " classes"));
    if (apkMan) lines.push(T(apkMan.permissions.length + " إذن · " + apkMan.components.length + " مكوّن", apkMan.permissions.length + " permissions · " + apkMan.components.length + " components"));
  } else if (S.format === "pe" || S.format === "elf") {
    lines.push(i.kind + " · " + i.machineName + (i.subsystemName ? " · " + i.subsystemName : ""));
    lines.push(T("نقطة الدخول 0x", "entry 0x") + hex(i.entry, 8) + T(" · " + i.numSections + " سكشن", " · " + i.numSections + " sections"));
    lines.push(T("سكاشن قابلة للتنفيذ: " + i.sections.filter((s) => s.exec).length, "executable sections: " + i.sections.filter((s) => s.exec).length));
  } else lines.push(T("ملف خام من غير ترويسة معروفة.", "A raw file with no known header."));
  lines.push(fmtSize(size) + " · " + S.name);
  if (S.hash) lines.push("sha256 " + S.hash.sha256.slice(0, 32) + "…");
  return lines.join(" · ");
}

async function askPlan(op, p) {
  if (op === "app_name") return askPlanAppName(p);
  if (op === "version_name") return askPlanVersion(p, false);
  if (op === "version_code") return askPlanVersion(p, true);
  if (op === "perm_remove") return askPlanPerm(p);
  if (op === "string_replace") return askPlanReplace(p);
  if (op === "gate_flip") return askPlanGate(p);
  if (op === "icon") return askPlanIcon(p);
  if (op === "nop") return askPlanBytes(p, true);
  if (op === "patch_bytes") return askPlanBytes(p, false);
  return { text: T("مش عارف العملية دي.", "I do not know that operation.") };
}

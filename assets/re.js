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
          funcs.push({ name: "#" + (val & 0xffff), ordinal: true });
        } else {
          const hintOff = out.rvaToOffset(val);
          funcs.push({ name: hintOff > 0 ? r.str(hintOff + 2, 256) : "?", ordinal: false });
        }
        tOff += step;
      }
      out.imports.push({ dll, funcs });
      off += 20;
    }
  }
  /* exports */
  const expDir = out.dirs.find((d) => d.index === 0);
  if (expDir && expDir.rva) {
    const o = out.rvaToOffset(expDir.rva);
    if (o > 0 && r.has(o, 40)) {
      const nNames = r.u32(o + 24), namesRva = r.u32(o + 32), base = r.u32(o + 16);
      let nOff = out.rvaToOffset(namesRva);
      for (let i = 0; i < Math.min(nNames, 2048) && nOff > 0; i++) {
        const nr = r.u32(nOff + i * 4);
        const so = out.rvaToOffset(nr);
        if (so > 0) out.exports.push({ name: r.str(so, 256), index: base + i });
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
        out.push({ offset: start, kind: "ascii", text: String.fromCharCode.apply(null, run) });
        if (out.length >= limit) return out;
      }
      run = [];
    }
  }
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

const S = {
  name: "", bytes: null, work: null, format: "bin", info: null,
  edits: [], hexPage: 0, tab: "overview", strings: [], strQuery: "", checksumFix: true,
};

function bytesChanged() {
  if (!S.bytes) return 0;
  let n = 0;
  const a = S.bytes, b = S.work;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) n++;
  return n;
}

function sectionAt(off) {
  const i = S.info;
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
  el.innerHTML = '<div class="re-grid">' + rows.join("") + "</div>" +
    '<p class="re-note">' + T("كل الأرقام دي مقروءة من ملفك نفسه، مفيش حاجة مكتوبة جاهزة.",
      "Every number here is read out of your own file. Nothing is canned.") + "</p>";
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
    h += "<tr><td class='nm'>" + esc(s.name) + "</td><td class='mono' dir='ltr'>0x" + hex(s.va, 8) + "</td><td class='mono'>" + fmtSize(s.vsize) +
      "</td><td class='mono' dir='ltr'>" + s.rawPtr + "</td><td class='mono' dir='ltr'>" + s.entropy.toFixed(2) + bar(s.entropy) + "</td><td class='fl'>" + flags(s) + "</td></tr>";
  });
  h += "</tbody></table></div>";
  h += '<p class="re-note">' + T("الإنتروبي قرب 8 معناه بيانات مضغوطة أو مشفّرة. X تنفيذ، W كتابة، R قراءة.",
    "Entropy near 8 means packed or encrypted data. X is execute, W write, R read.") + "</p>";
  el.innerHTML = h;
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
    h += '<details class="re-imp"><summary><span class="mono">' + esc(d.dll) + "</span><b>" + d.funcs.length + "</b></summary><ul>";
    d.funcs.forEach((f) => { h += "<li class='mono" + (f.ordinal ? " ord" : "") + "'>" + esc(f.name) + "</li>"; });
    h += "</ul></details>";
  });
  if (i.exports && i.exports.length) {
    h += '<h3 class="re-h3">' + T("المُصدَّر", "Exports") + " (" + i.exports.length + ")</h3><ul class='re-exp'>";
    i.exports.slice(0, 200).forEach((e) => { h += "<li class='mono'>" + esc(e.name) + "</li>"; });
    h += "</ul>";
  }
  el.innerHTML = h;
}

function renderStrings() {
  const el = $("pane-strings");
  const q = S.strQuery.toLowerCase();
  const list = q ? S.strings.filter((s) => s.text.toLowerCase().includes(q)) : S.strings;
  const shown = list.slice(0, 400);
  let h = '<div class="re-strbar"><input id="strq" type="search" value="' + esc(S.strQuery) + '" placeholder="' +
    T("دوّر في النصوص", "Search the strings") + '" data-en-ph="Search the strings" aria-label="' + T("دوّر في النصوص", "Search the strings") + '">' +
    '<span class="re-count">' + list.length.toLocaleString() + " / " + S.strings.length.toLocaleString() + "</span></div>";
  h += '<div class="re-scroll re-strlist">';
  shown.forEach((s) => {
    h += '<button type="button" class="re-strow" data-off="' + s.offset + '"><span class="mono dim">0x' + hex(s.offset, 6) +
      '</span><span class="mono">' + esc(s.text.slice(0, 160)) + "</span></button>";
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
  const h = $("ehint");
  if (!h) return;
  h.textContent = msg;
  h.classList.toggle("bad", !!bad);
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
      const sec = sectionAt(e.offset);
      h += "<tr class='" + (e.undone ? "undone" : "") + "'><td class='mono' dir='ltr'>0x" + hex(e.offset, 6) + "</td><td class='mono' dir='ltr'>" +
        e.before.map(hex2).join(" ") + "</td><td class='mono' dir='ltr'>" + e.after.map(hex2).join(" ") + "</td><td>" +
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
    const e = S.edits[parseInt(b.dataset.undo, 10)];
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
  const out = { ok: true, changed, parsed, lines: [] };
  if (S.format === "pe") {
    if (parsed.format !== "pe") { out.ok = false; out.lines.push(T("الترويسة بقت غير صالحة: الملف مش PE بعد التعديل.", "The header no longer parses: the file is not a PE any more.")); }
    else {
      out.lines.push(T("PE32 سليم بعد التعديل · ", "Still a valid PE · ") + parsed.info.kind + " · " + parsed.info.numSections + " " + T("سكشن", "sections"));
      if (parsed.info.entry !== S.info.entry) out.lines.push(T("نقطة الدخول اتغيّرت: 0x", "Entry point changed: 0x") + hex(parsed.info.entry, 8));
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
    const csOff = S.info.peOffset + 4 + 20 + 64;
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
    '<label>' + T("عدد التعليمات", "Instructions") + ' <select id="discount"><option>40</option><option selected>80</option><option>160</option><option>400</option></select></label>' +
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
    const res = await engine.disassemble(S.work, {
      arch, address: t.address, offset: t.offset, count,
      length: Math.min(t.len || 4096, 65536),
    });
    $("disver").textContent = "capstone " + res.version + " · " + res.arch;
    if (!res.instructions.length) {
      out.innerHTML = '<p class="re-note bad">' + T("المحرك مرجّعش تعليمات من المكان ده.", "The engine returned no instructions there.") + "</p>";
      return;
    }
    let h = '<div class="re-scroll"><table class="re-tbl dis"><thead><tr><th>' + T("العنوان", "Address") + "</th><th>" + T("البايتات", "Bytes") + "</th><th>" + T("التعليمة", "Instruction") + "</th></tr></thead><tbody>";
    res.instructions.forEach((ins) => {
      h += "<tr><td class='mono dim' dir='ltr'>0x" + hex(ins.address, 8) + "</td><td class='mono dim' dir='ltr'>" +
        Array.from(ins.bytes).map(hex2).join(" ") + "</td><td class='mono ins' dir='ltr'>" + esc(ins.mnemonic) +
        (ins.opStr ? " <span class='ops'>" + esc(ins.opStr) + "</span>" : "") + "</td></tr>";
    });
    h += "</tbody></table></div>";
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

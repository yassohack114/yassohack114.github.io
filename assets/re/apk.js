/* apk.js — an Android APK read in the browser: the ZIP, the binary manifest,
   classes.dex and the resources.arsc string pool. Pure functions, no DOM, so
   the same file runs in node for tests.

   Nothing here touches the network. Everything works on the bytes you hand it. */

const u8 = (b, o) => b[o];
const u16 = (b, o) => (b[o] | (b[o + 1] << 8)) >>> 0;
const u32 = (b, o) => ((b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0);
const u64 = (b, o) => (u32(b, o) + u32(b, o + 4) * 4294967296);

export function crc32(bytes) {
  let c, crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    c = (crc ^ bytes[i]) & 0xff;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    crc = (crc >>> 8) ^ c;
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/* ---------------- inflate / deflate ---------------- */

export async function inflateRaw(bytes) {
  if (typeof DecompressionStream === "undefined") throw new Error("this browser has no DecompressionStream");
  const ds = new DecompressionStream("deflate-raw");
  const stream = new Blob([bytes]).stream().pipeThrough(ds);
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

export async function deflateRaw(bytes) {
  if (typeof CompressionStream === "undefined") return null;
  const cs = new CompressionStream("deflate-raw");
  const stream = new Blob([bytes]).stream().pipeThrough(cs);
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

/* ---------------- ZIP ---------------- */

/* readRange(off, len) -> Promise<Uint8Array> */
export async function readZip(readRange, size) {
  const tailLen = Math.min(size, 65557);
  const tailStart = size - tailLen;
  const tail = await readRange(tailStart, tailLen);
  let eocd = -1;
  for (let i = tail.length - 22; i >= 0; i--) {
    if (tail[i] === 0x50 && tail[i + 1] === 0x4b && tail[i + 2] === 0x05 && tail[i + 3] === 0x06) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("no end-of-central-directory record: this is not a ZIP");
  let count = u16(tail, eocd + 10);
  let cdSize = u32(tail, eocd + 12);
  let cdOff = u32(tail, eocd + 16);
  let cdEnd = eocd;
  if (count === 0xffff || cdSize === 0xffffffff || cdOff === 0xffffffff) {
    for (let i = eocd - 20; i >= 0; i--) {
      if (u32(tail, i) === 0x07064b50) {
        const z64 = u64(tail, i + 8);
        const rec = await readRange(z64 - tailStart, 56);
        count = u64(rec, 32);
        cdSize = u64(rec, 40);
        cdOff = u64(rec, 48);
        cdEnd = z64 - tailStart;
        break;
      }
    }
  }
  const cd = await readRange(cdOff, Math.min(cdSize, size - cdOff));
  const entries = [];
  let p = 0;
  while (p + 46 <= cd.length && u32(cd, p) === 0x02014b50) {
    const flags = u16(cd, p + 8);
    const method = u16(cd, p + 10);
    const crc = u32(cd, p + 16);
    const csize = u32(cd, p + 20);
    const usize = u32(cd, p + 24);
    const nameLen = u16(cd, p + 28);
    const extraLen = u16(cd, p + 30);
    const commentLen = u16(cd, p + 32);
    const localOff = u32(cd, p + 42);
    const name = utf8(cd.subarray(p + 46, p + 46 + nameLen));
    entries.push({
      name, method, crc, csize, usize, flags, localOff, cdOff: cdOff + p,
      deflated: method === 8, stored: method === 0,
      encrypted: !!(flags & 1),
      dataOff: -1,
    });
    p += 46 + nameLen + extraLen + commentLen;
  }
  /* local headers carry the real data offset (the extra field can differ) */
  for (const e of entries) {
    const lh = await readRange(e.localOff, 30);
    if (u32(lh, 0) !== 0x04034b50) { e.dataOff = -1; continue; }
    e.dataOff = e.localOff + 30 + u16(lh, 26) + u16(lh, 28);
  }
  return { entries, count: entries.length, cdOff, cdSize, eocd: tailStart + eocd, tailStart, tail };
}

export function utf8(bytes) {
  if (typeof TextDecoder !== "undefined") return new TextDecoder("utf-8").decode(bytes);
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return s;
}

export async function readEntry(readRange, e) {
  const raw = await readRange(e.dataOff, e.csize);
  if (e.method === 0) return raw;
  if (e.method === 8) return inflateRaw(raw);
  throw new Error("compression method " + e.method + " is not supported here");
}

/* Build a ZIP from {name, data}. Returns { parts, size } so a big APK never
   has to be one contiguous buffer. */
export async function buildZip(files, onProgress) {
  const parts = [];
  const central = [];
  let off = 0;
  const enc = new TextEncoder();
  for (let i = 0; i < files.length; i++) {
    const f = files[i];
    const nameBytes = enc.encode(f.name);
    let method = 0;
    let body = f.data;
    let crc = crc32(f.data);
    if (f.deflate !== false && f.data.length > 64) {
      const d = await deflateRaw(f.data);
      if (d && d.length < f.data.length) { method = 8; body = d; }
    }
    /* an uncompressed entry is padded to a 4-byte boundary, the way zipalign
       does it: Android R+ refuses to install an APK whose resources.arsc is
       not stored and aligned */
    let extra = 0;
    if (method === 0) {
      const head = 30 + nameBytes.length;
      extra = (4 - ((off + head) % 4)) % 4;
    }
    const lh = new Uint8Array(30 + nameBytes.length + extra);
    const dv = new DataView(lh.buffer);
    dv.setUint32(0, 0x04034b50, true);
    dv.setUint16(4, 20, true);
    dv.setUint16(6, 0x0800, true);
    dv.setUint16(8, method, true);
    dv.setUint16(10, 0, true);
    dv.setUint16(12, 0x21, true);
    dv.setUint32(14, crc, true);
    dv.setUint32(18, body.length, true);
    dv.setUint32(22, f.data.length, true);
    dv.setUint16(26, nameBytes.length, true);
    dv.setUint16(28, extra, true);
    lh.set(nameBytes, 30);
    parts.push(lh, body);
    central.push({ name: f.name, nameBytes, method, crc, csize: body.length, usize: f.data.length, off });
    off += lh.length + body.length;
    if (onProgress) onProgress((i + 1) / files.length);
  }
  const cdStart = off;
  for (const c of central) {
    const h = new Uint8Array(46 + c.nameBytes.length);
    const dv = new DataView(h.buffer);
    dv.setUint32(0, 0x02014b50, true);
    dv.setUint16(4, 20, true);
    dv.setUint16(6, 20, true);
    dv.setUint16(8, 0x0800, true);
    dv.setUint16(10, c.method, true);
    dv.setUint16(12, 0, true);
    dv.setUint16(14, 0x21, true);
    dv.setUint32(16, c.crc, true);
    dv.setUint32(20, c.csize, true);
    dv.setUint32(24, c.usize, true);
    dv.setUint16(28, c.nameBytes.length, true);
    dv.setUint32(42, c.off, true);
    h.set(c.nameBytes, 46);
    parts.push(h);
    off += h.length;
  }
  const eocd = new Uint8Array(22);
  const edv = new DataView(eocd.buffer);
  edv.setUint32(0, 0x06054b50, true);
  edv.setUint16(8, central.length, true);
  edv.setUint16(10, central.length, true);
  edv.setUint32(12, off - cdStart, true);
  edv.setUint32(16, cdStart, true);
  parts.push(eocd);
  return { parts, size: off + eocd.length };
}

/* ---------------- Android binary XML ---------------- */

const AXML_NS = "http://schemas.android.com/apk/res/android";

function readStringPool(b, start, limit) {
  const headerSize = u16(b, start + 2);
  const size = u32(b, start + 4);
  const count = u32(b, start + 8);
  const flags = u32(b, start + 16);
  const stringsStart = u32(b, start + 20);
  const utf8Flag = !!(flags & 0x100);
  const out = [];
  const base = start + stringsStart;
  for (let i = 0; i < count; i++) {
    const off = base + u32(b, start + headerSize + i * 4);
    if (off < 0 || off >= Math.min(limit, b.length)) { out.push(""); continue; }
    if (utf8Flag) {
      let p = off;
      let n = b[p++];
      if (n & 0x80) { n = ((n & 0x7f) << 8) | b[p++]; }
      let m = b[p++];
      if (m & 0x80) { m = ((m & 0x7f) << 8) | b[p++]; }
      out.push(utf8(b.subarray(p, p + m)));
    } else {
      let p = off;
      let n = u16(b, p); p += 2;
      if (n & 0x8000) { n = ((n & 0x7fff) << 16) | u16(b, p); p += 2; }
      let s = "";
      for (let k = 0; k < n; k++) s += String.fromCharCode(u16(b, p + k * 2));
      out.push(s);
    }
  }
  return { strings: out, size };
}

const AXML_TYPE = {
  0x00: "null", 0x01: "ref", 0x02: "attr", 0x03: "string", 0x04: "float",
  0x05: "dimension", 0x06: "fraction", 0x10: "int", 0x11: "hex", 0x12: "bool",
  0x1c: "color",
};

export function parseAxml(b) {
  if (!b || b.length < 8 || u16(b, 0) !== 0x0003) return null;
  let p = u16(b, 2);
  const strings = [];
  let resMap = [];
  const root = { name: "#document", attrs: {}, children: [] };
  const stack = [root];
  const facts = { package: "", versionCode: "", versionName: "", minSdk: "", targetSdk: "", permissions: [], components: [] };
  const attrName = (ns, name) => (ns === AXML_NS || ns === "" ? name : name);
  while (p + 8 <= b.length) {
    const type = u16(b, p);
    const headerSize = u16(b, p + 2);
    const size = u32(b, p + 4);
    if (size <= 0) break;
    if (type === 0x0001) {
      const pool = readStringPool(b, p, p + size);
      pool.strings.forEach((s) => strings.push(s));
    } else if (type === 0x0180) {
      const n = (size - headerSize) / 4;
      for (let i = 0; i < n; i++) resMap.push(u32(b, p + headerSize + i * 4));
    } else if (type === 0x0102) {
      const ns = strings[u32(b, p + 16)] || "";
      const name = strings[u32(b, p + 20)] || "";
      const attrStart = u16(b, p + 24);
      const attrSize = u16(b, p + 26);
      const attrCount = u16(b, p + 28);
      const node = { name, ns, attrs: {}, children: [], line: u32(b, p + 8) };
      for (let i = 0; i < attrCount; i++) {
        const a = p + 16 + attrStart + i * attrSize;
        const aNs = strings[u32(b, a)] || "";
        const aName = strings[u32(b, a + 4)] || "";
        const rawIdx = u32(b, a + 8);
        const dType = b[a + 15];
        const data = u32(b, a + 16);
        let value;
        if (rawIdx !== 0xffffffff && strings[rawIdx] !== undefined) value = strings[rawIdx];
        else if (dType === 0x03) value = strings[data] !== undefined ? strings[data] : "";
        else if (dType === 0x12) value = data ? "true" : "false";
        else if (dType === 0x10) value = String(data | 0);
        else if (dType === 0x11) value = "0x" + data.toString(16);
        else if (dType === 0x01) value = "@ref/0x" + data.toString(16);
        else if (dType === 0x00) value = "";
        else value = "(" + (AXML_TYPE[dType] || "type" + dType) + ") 0x" + data.toString(16);
        const key = aNs === AXML_NS ? "android:" + aName : aName;
        node.attrs[key] = value;
      }
      const parent = stack[stack.length - 1];
      parent.children.push(node);
      stack.push(node);
      const nm = name;
      if (nm === "manifest") {
        facts.package = node.attrs.package || "";
        facts.versionCode = node.attrs["android:versionCode"] || "";
        facts.versionName = node.attrs["android:versionName"] || "";
      }
      if (nm === "uses-sdk") {
        facts.minSdk = node.attrs["android:minSdkVersion"] || "";
        facts.targetSdk = node.attrs["android:targetSdkVersion"] || "";
      }
      if (nm === "uses-permission" || nm === "uses-permission-sdk-23") {
        const p2 = node.attrs["android:name"] || "";
        if (p2) facts.permissions.push(p2);
      }
      if (["activity", "activity-alias", "service", "receiver", "provider"].indexOf(nm) >= 0) {
        facts.components.push({
          type: nm, name: node.attrs["android:name"] || "",
          exported: node.attrs["android:exported"] || "",
          permission: node.attrs["android:permission"] || "",
          node,
        });
      }
    } else if (type === 0x0103) {
      if (stack.length > 1) stack.pop();
    }
    p += size;
  }
  facts.intentFilters = [];
  const walk = (n) => {
    if (n.name === "intent-filter") facts.intentFilters.push(n);
    n.children.forEach(walk);
  };
  walk(root);
  facts.xml = renderXml(root);
  facts.strings = strings;
  return facts;
}

function renderXml(root) {
  const lines = [];
  const attrStr = (n) => Object.keys(n.attrs).map((k) => ' ' + k + '="' + String(n.attrs[k]).replace(/"/g, "&quot;") + '"').join("");
  const walk = (n, depth) => {
    const pad = "  ".repeat(depth);
    if (n === root) { n.children.forEach((c) => walk(c, depth)); return; }
    if (!n.children.length) {
      lines.push(pad + "<" + n.name + attrStr(n) + "/>");
      return;
    }
    lines.push(pad + "<" + n.name + attrStr(n) + ">");
    n.children.forEach((c) => walk(c, depth + 1));
    lines.push(pad + "</" + n.name + ">");
  };
  walk(root, 0);
  return lines.join("\n");
}

/* ---------------- resources.arsc ---------------- */

export function parseArscStrings(b) {
  if (!b || b.length < 12 || u16(b, 0) !== 0x0002) return null;
  const headerSize = u16(b, 2);
  const size = u32(b, 4);
  let p = headerSize;
  const pools = [];
  while (p + 8 <= Math.min(size, b.length)) {
    const type = u16(b, p);
    const csize = u32(b, p + 4);
    if (csize <= 0) break;
    if (type === 0x0001) {
      const pool = readStringPool(b, p, p + csize);
      pools.push(pool.strings);
    }
    p += csize;
  }
  return { pools, strings: pools.length ? pools[0] : [], total: size };
}

/* ---------------- DEX ---------------- */

const DEX_OPS = "nop 10x|move 12x|move/from16 22x|move/16 32x|move-wide 12x|move-wide/from16 22x|move-wide/16 32x|move-object 12x|move-object/from16 22x|move-object/16 32x|move-result 11x|move-result-wide 11x|move-result-object 11x|move-exception 11x|return-void 10x|return 11x|return-wide 11x|return-object 11x|const/4 11n|const/16 21s|const 31i|const/high16 21h|const-wide/16 21s|const-wide/32 31i|const-wide 51l|const-wide/high16 21h|const-string 21c|const-string/jumbo 31c|const-class 21c|monitor-enter 11x|monitor-exit 11x|check-cast 21c|instance-of 22c|array-length 12x|new-instance 21c|new-array 22c|filled-new-array 35c|filled-new-array/range 3rc|fill-array-data 31t|throw 11x|goto 10t|goto/16 20t|goto/32 30t|packed-switch 31t|sparse-switch 31t|cmpl-float 23x|cmpg-float 23x|cmpl-double 23x|cmpg-double 23x|cmp-long 23x|if-eq 22t|if-ne 22t|if-lt 22t|if-ge 22t|if-gt 22t|if-le 22t|if-eqz 21t|if-nez 21t|if-ltz 21t|if-gez 21t|if-gtz 21t|if-lez 21t|unused 10x|unused 10x|unused 10x|unused 10x|unused 10x|unused 10x|aget 23x|aget-wide 23x|aget-object 23x|aget-boolean 23x|aget-byte 23x|aget-char 23x|aget-short 23x|aput 23x|aput-wide 23x|aput-object 23x|aput-boolean 23x|aput-byte 23x|aput-char 23x|aput-short 23x|iget 22c|iget-wide 22c|iget-object 22c|iget-boolean 22c|iget-byte 22c|iget-char 22c|iget-short 22c|iput 22c|iput-wide 22c|iput-object 22c|iput-boolean 22c|iput-byte 22c|iput-char 22c|iput-short 22c|sget 21c|sget-wide 21c|sget-object 21c|sget-boolean 21c|sget-byte 21c|sget-char 21c|sget-short 21c|sput 21c|sput-wide 21c|sput-object 21c|sput-boolean 21c|sput-byte 21c|sput-char 21c|sput-short 21c|invoke-virtual 35c|invoke-super 35c|invoke-direct 35c|invoke-static 35c|invoke-interface 35c|unused 10x|invoke-virtual/range 3rc|invoke-super/range 3rc|invoke-direct/range 3rc|invoke-static/range 3rc|invoke-interface/range 3rc|unused 10x|unused 10x|neg-int 12x|not-int 12x|neg-long 12x|not-long 12x|neg-float 12x|neg-double 12x|int-to-long 12x|int-to-float 12x|int-to-double 12x|long-to-int 12x|long-to-float 12x|long-to-double 12x|float-to-int 12x|float-to-long 12x|float-to-double 12x|double-to-int 12x|double-to-long 12x|double-to-float 12x|int-to-byte 12x|int-to-char 12x|int-to-short 12x|add-int 23x|sub-int 23x|mul-int 23x|div-int 23x|rem-int 23x|and-int 23x|or-int 23x|xor-int 23x|shl-int 23x|shr-int 23x|ushr-int 23x|add-long 23x|sub-long 23x|mul-long 23x|div-long 23x|rem-long 23x|and-long 23x|or-long 23x|xor-long 23x|shl-long 23x|shr-long 23x|ushr-long 23x|add-float 23x|sub-float 23x|mul-float 23x|div-float 23x|rem-float 23x|add-double 23x|sub-double 23x|mul-double 23x|div-double 23x|rem-double 23x|add-int/2addr 12x|sub-int/2addr 12x|mul-int/2addr 12x|div-int/2addr 12x|rem-int/2addr 12x|and-int/2addr 12x|or-int/2addr 12x|xor-int/2addr 12x|shl-int/2addr 12x|shr-int/2addr 12x|ushr-int/2addr 12x|add-long/2addr 12x|sub-long/2addr 12x|mul-long/2addr 12x|div-long/2addr 12x|rem-long/2addr 12x|and-long/2addr 12x|or-long/2addr 12x|xor-long/2addr 12x|shl-long/2addr 12x|shr-long/2addr 12x|ushr-long/2addr 12x|add-float/2addr 12x|sub-float/2addr 12x|mul-float/2addr 12x|div-float/2addr 12x|rem-float/2addr 12x|add-double/2addr 12x|sub-double/2addr 12x|mul-double/2addr 12x|div-double/2addr 12x|rem-double/2addr 12x|add-int/lit16 22s|rsub-int 22s|mul-int/lit16 22s|div-int/lit16 22s|rem-int/lit16 22s|and-int/lit16 22s|or-int/lit16 22s|xor-int/lit16 22s|add-int/lit8 22b|rsub-int/lit8 22b|mul-int/lit8 22b|div-int/lit8 22b|rem-int/lit8 22b|and-int/lit8 22b|or-int/lit8 22b|xor-int/lit8 22b|shl-int/lit8 22b|shr-int/lit8 22b|ushr-int/lit8 22b|unused 10x|unused 10x|unused 10x|unused 10x|unused 10x|unused 10x|unused 10x|unused 10x|unused 10x|unused 10x|unused 10x|unused 10x|unused 10x|unused 10x|unused 10x|unused 10x|unused 10x|unused 10x|unused 10x|unused 10x|unused 10x|unused 10x|unused 10x|invoke-polymorphic 45cc|invoke-polymorphic/range 4rcc|invoke-custom 35c|invoke-custom/range 3rc|const-method-handle 21c|const-method-type 21c".split("|").map((s) => {
  const sp = s.lastIndexOf(" ");
  return { name: s.slice(0, sp), fmt: s.slice(sp + 1) };
});

const FMT_SIZE = { "10x": 1, "12x": 1, "11n": 1, "11x": 1, "10t": 1, "20t": 2, "22x": 2, "21t": 2, "21s": 2, "21h": 2, "21c": 2, "23x": 2, "22b": 2, "22t": 2, "22s": 2, "22c": 2, "32x": 3, "30t": 3, "31i": 3, "31t": 3, "31c": 3, "35c": 3, "3rc": 3, "45cc": 4, "4rcc": 4, "51l": 5 };

function uleb(b, o) {
  let v = 0, shift = 0, p = o;
  for (;;) {
    const x = b[p++];
    v |= (x & 0x7f) << shift;
    if (!(x & 0x80)) break;
    shift += 7;
    if (shift > 35) break;
  }
  return { v: v >>> 0, n: p - o };
}

function mutf8(b, o) {
  let p = o;
  const r = uleb(b, p); p += r.n;
  let s = "";
  const end = p + r.v;
  while (p < end && p < b.length) {
    const a = b[p++];
    if (a < 0x80) s += String.fromCharCode(a);
    else if ((a & 0xe0) === 0xc0 && p < end) { const c = b[p++]; s += String.fromCharCode(((a & 0x1f) << 6) | (c & 0x3f)); }
    else if ((a & 0xf0) === 0xe0 && p + 1 < end) { const c = b[p++], d = b[p++]; s += String.fromCharCode(((a & 0x0f) << 12) | ((c & 0x3f) << 6) | (d & 0x3f)); }
    else s += "?";
  }
  return s;
}

export function parseDex(b) {
  if (!b || b.length < 0x70) return null;
  if (!(b[0] === 0x64 && b[1] === 0x65 && b[2] === 0x78 && b[3] === 0x0a)) return null;
  const version = String.fromCharCode(b[4], b[5], b[6]);
  const stringIdsSize = u32(b, 0x38), stringIdsOff = u32(b, 0x3c);
  const typeIdsSize = u32(b, 0x40), typeIdsOff = u32(b, 0x44);
  const protoIdsSize = u32(b, 0x48), protoIdsOff = u32(b, 0x4c);
  const fieldIdsSize = u32(b, 0x50), fieldIdsOff = u32(b, 0x54);
  const methodIdsSize = u32(b, 0x58), methodIdsOff = u32(b, 0x5c);
  const classDefsSize = u32(b, 0x60), classDefsOff = u32(b, 0x64);
  const strings = [];
  for (let i = 0; i < stringIdsSize; i++) {
    const off = u32(b, stringIdsOff + i * 4);
    strings.push(mutf8(b, off));
  }
  const types = [];
  for (let i = 0; i < typeIdsSize; i++) types.push(strings[u32(b, typeIdsOff + i * 4)] || "");
  const protos = [];
  for (let i = 0; i < protoIdsSize; i++) {
    const o = protoIdsOff + i * 12;
    const ret = types[u32(b, o + 4)] || "";
    const paramsOff = u32(b, o + 8);
    const params = [];
    if (paramsOff) {
      const n = u32(b, paramsOff);
      for (let k = 0; k < n; k++) params.push(types[u32(b, paramsOff + 4 + k * 2)] || "");
    }
    protos.push({ ret, params, shorty: strings[u32(b, o)] || "" });
  }
  const fields = [];
  for (let i = 0; i < fieldIdsSize; i++) {
    const o = fieldIdsOff + i * 8;
    fields.push({ cls: types[u16(b, o)] || "", type: types[u16(b, o + 2)] || "", name: strings[u32(b, o + 4)] || "" });
  }
  const methods = [];
  for (let i = 0; i < methodIdsSize; i++) {
    const o = methodIdsOff + i * 8;
    const pr = protos[u16(b, o + 2)] || { ret: "?", params: [] };
    methods.push({ cls: types[u16(b, o)] || "", name: strings[u32(b, o + 4)] || "", ret: pr.ret, params: pr.params });
  }
  const classes = [];
  for (let i = 0; i < classDefsSize; i++) {
    const o = classDefsOff + i * 32;
    const name = types[u32(b, o)] || "";
    const access = u32(b, o + 4);
    const superName = types[u32(b, o + 8)] || "";
    const dataOff = u32(b, o + 24);
    const cls = { idx: i, name, access, superName, methods: [], fields: [] };
    if (dataOff) {
      let p = dataOff;
      const sf = uleb(b, p); p += sf.n;
      const inf = uleb(b, p); p += inf.n;
      const dm = uleb(b, p); p += dm.n;
      const vm = uleb(b, p); p += vm.n;
      for (let k = 0; k < sf.v + inf.v; k++) {
        const f = uleb(b, p); p += f.n;
        const ac = uleb(b, p); p += ac.n;
        cls.fields.push({ idx: f.v, access: ac.v });
      }
      let idx = 0;
      for (let k = 0; k < dm.v + vm.v; k++) {
        const d = uleb(b, p); p += d.n;
        idx += d.v;
        const ac = uleb(b, p); p += ac.n;
        const co = uleb(b, p); p += co.n;
        const mi = methods[idx];
        cls.methods.push({
          idx, access: ac.v, codeOff: co.v,
          name: mi ? mi.name : "?" + idx,
          ret: mi ? mi.ret : "",
          params: mi ? mi.params : [],
          direct: k < dm.v,
        });
      }
    }
    classes.push(cls);
  }
  return {
    version, strings, types, protos, fields, methods, classes,
    counts: { strings: stringIdsSize, types: typeIdsSize, protos: protoIdsSize, fields: fieldIdsSize, methods: methodIdsSize, classes: classDefsSize },
    bytes: b,
  };
}

/* one method's code item, with the Dalvik instructions decoded */
export function readCode(dex, codeOff) {
  const b = dex.bytes;
  if (!codeOff || codeOff + 16 > b.length) return null;
  const registers = u16(b, codeOff);
  const ins = u16(b, codeOff + 2);
  const outs = u16(b, codeOff + 4);
  const tries = u16(b, codeOff + 6);
  const insnsSize = u32(b, codeOff + 12);
  const insnsOff = codeOff + 16;
  const insns = [];
  for (let i = 0; i < insnsSize; i++) insns.push(u16(b, insnsOff + i * 2));
  return { registers, ins, outs, tries, insnsSize, insnsOff, insns };
}

function s16(v) { return v & 0x8000 ? v - 0x10000 : v; }
function s32(v) { return v | 0; }

export function disasmMethod(dex, code) {
  const out = [];
  const ins = code.insns;
  let i = 0;
  let bad = 0;
  const reg = (n) => "v" + n;
  const strOf = (idx) => dex.strings[idx] !== undefined ? JSON.stringify(dex.strings[idx]) : "#" + idx;
  const typeOf = (idx) => dex.types[idx] || "#" + idx;
  const methOf = (idx) => {
    const m = dex.methods[idx];
    return m ? m.cls + "->" + m.name + "(" + m.params.join("") + ")" + m.ret : "#" + idx;
  };
  const fldOf = (idx) => {
    const f = dex.fields[idx];
    return f ? f.cls + "->" + f.name + ":" + f.type : "#" + idx;
  };
  const protoOf = (idx) => {
    const p = dex.protos[idx];
    return p ? "(" + p.params.join("") + ")" + p.ret : "#" + idx;
  };
  while (i < ins.length) {
    const unit = ins[i];
    const op = unit & 0xff;
    const info = DEX_OPS[op];
    let fmt = info.fmt;
    let name = info.name;
    let size = FMT_SIZE[fmt] || 1;
    /* payload pseudo-instructions sit under nop */
    if (op === 0x00 && unit !== 0) {
      const kind = unit >> 8;
      if (kind === 0x01) {
        const width = ins[i + 1];
        size = width * 2 + 4;
        name = "packed-switch-payload";
        fmt = "payload";
      } else if (kind === 0x02) {
        const width = ins[i + 1];
        size = width * 4 + 2;
        name = "sparse-switch-payload";
        fmt = "payload";
      } else if (kind === 0x03) {
        const width = ins[i + 1];
        const elemWidth = ins[i + 2];
        size = Math.ceil((width * elemWidth) / 2) + 4;
        name = "fill-array-data-payload";
        fmt = "payload";
      }
    }
    if (i + size > ins.length) { bad += ins.length - i; break; }
    const a = (unit >> 8) & 0xf, bb = (unit >> 12) & 0xf;
    const u1 = ins[i + 1] || 0, u2 = ins[i + 2] || 0, u3 = ins[i + 3] || 0, u4 = ins[i + 4] || 0;
    let text = name;
    if (fmt === "10x") text = name;
    else if (fmt === "12x") text = name + " " + reg(a) + ", " + reg(bb);
    else if (fmt === "11n") text = name + " " + reg(a) + ", #" + (bb & 0x8 ? bb - 16 : bb);
    else if (fmt === "11x") text = name + " " + reg(unit >> 8);
    else if (fmt === "10t") text = name + " -> " + (i + (unit >> 8 ? (unit >> 8) - 0x100 : 0));
    else if (fmt === "20t") text = name + " -> " + (i + s16(u1));
    else if (fmt === "22x") text = name + " " + reg(unit >> 8) + ", " + reg(u1);
    else if (fmt === "21t") text = name + " " + reg(unit >> 8) + ", -> " + (i + s16(u1));
    else if (fmt === "21s") text = name + " " + reg(unit >> 8) + ", #" + s16(u1);
    else if (fmt === "21h") text = name + " " + reg(unit >> 8) + ", #" + ((s16(u1) << 16) >> 16);
    else if (fmt === "21c") {
      const idx = u1;
      const v = op === 0x1a || op === 0x1b ? strOf(idx) : op === 0x1c || op === 0x1f || op === 0x22 ? typeOf(idx) : "#" + idx;
      text = name + " " + reg(unit >> 8) + ", " + v;
    } else if (fmt === "23x") text = name + " " + reg(unit >> 8) + ", " + reg(u1 & 0xff) + ", " + reg(u1 >> 8);
    else if (fmt === "22b") text = name + " " + reg(unit >> 8) + ", " + reg(u1 & 0xff) + ", #" + (u1 >> 8 & 0x80 ? (u1 >> 8) - 0x100 : u1 >> 8);
    else if (fmt === "22t") text = name + " " + reg(a) + ", " + reg(bb) + ", -> " + (i + s16(u1));
    else if (fmt === "22s") text = name + " " + reg(a) + ", " + reg(bb) + ", #" + s16(u1);
    else if (fmt === "22c") text = name + " " + reg(a) + ", " + reg(bb) + ", " + fldOf(u1);
    else if (fmt === "32x") text = name + " " + reg(u1) + ", " + reg(u2);
    else if (fmt === "30t") text = name + " -> " + (i + s32(u1 | (u2 << 16)));
    else if (fmt === "31i") text = name + " " + reg(unit >> 8) + ", #" + s32(u1 | (u2 << 16));
    else if (fmt === "31t") text = name + " " + reg(unit >> 8) + ", -> " + (i + s32(u1 | (u2 << 16)));
    else if (fmt === "31c") text = name + " " + reg(unit >> 8) + ", " + strOf(u1 | (u2 << 16));
    else if (fmt === "35c" || fmt === "45cc") {
      const count = (unit >> 12) & 0xf;
      const idx = u1;
      const regs = [u2 & 0xf, (u2 >> 4) & 0xf, (u2 >> 8) & 0xf, (u2 >> 12) & 0xf, u3 & 0xf].slice(0, count);
      text = name + " {" + regs.map(reg).join(", ") + "}, " + methOf(idx) + (fmt === "45cc" ? ", " + protoOf(u3) : "");
      if (fmt === "45cc") size = 4;
    } else if (fmt === "3rc" || fmt === "4rcc") {
      const count = unit >> 8;
      const idx = u1;
      const first = u2;
      const regs = [];
      for (let k = 0; k < count; k++) regs.push(first + k);
      text = name + " {" + (count ? reg(first) + " .. " + reg(first + count - 1) : "") + "}, " + methOf(idx) + (fmt === "4rcc" ? ", " + protoOf(u3) : "");
      if (fmt === "4rcc") size = 4;
    } else if (fmt === "51l") {
      const lo = u1 | (u2 << 16);
      const hi = u3 | (u4 << 16);
      text = name + " " + reg(unit >> 8) + ", #0x" + ((hi >>> 0).toString(16) + (lo >>> 0).toString(16).padStart(8, "0"));
    } else if (fmt === "payload") {
      text = name + " (" + (size - (op === 0x00 && (unit >> 8) === 3 ? 4 : 2)) + " units of data)";
    }
    out.push({ offset: i, size, text, opcode: op });
    i += size;
  }
  return { instructions: out, consumed: i, total: ins.length, bad };
}

/* ---------------- the APK as a whole ---------------- */

export async function openApk(readRange, size) {
  const zip = await readZip(readRange, size);
  const find = (n) => zip.entries.find((e) => e.name === n);
  const apk = { zip, entries: zip.entries, manifest: null, manifestXml: "", dex: [], arsc: null, libs: [], manifestEntry: find("AndroidManifest.xml") };
  if (apk.manifestEntry && !apk.manifestEntry.encrypted) {
    try {
      const bytes = await readEntry(readRange, apk.manifestEntry);
      apk.manifest = parseAxml(bytes);
      apk.manifestXml = apk.manifest ? apk.manifest.xml : "";
    } catch (e) { apk.manifestError = e.message; }
  }
  for (const e of zip.entries) {
    if (/^classes\d*\.dex$/.test(e.name) && !e.encrypted) {
      try {
        const bytes = await readEntry(readRange, e);
        const dex = parseDex(bytes);
        if (dex) { dex.name = e.name; dex.entry = e; apk.dex.push(dex); }
      } catch (err) { /* an unreadable dex is reported by its absence */ }
    }
    if (e.name === "resources.arsc" && !e.encrypted) {
      try {
        const bytes = await readEntry(readRange, e);
        apk.arsc = parseArscStrings(bytes);
      } catch (err) { apk.arsc = null; }
    }
    if (/^lib\/.*\.so$/.test(e.name)) apk.libs.push(e);
  }
  return apk;
}

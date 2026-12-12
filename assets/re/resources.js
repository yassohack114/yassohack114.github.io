/* resources.js — PE resource tree, version info and icons.
   Pure functions only: no DOM, no globals, so the same file runs in node for tests. */

const align = (v, a) => Math.ceil(v / a) * a;

export const RT_NAME = {
  1: "CURSOR", 2: "BITMAP", 3: "ICON", 4: "MENU", 5: "DIALOG", 6: "STRING",
  7: "FONTDIR", 8: "FONT", 9: "ACCEL", 10: "RCDATA", 11: "MSG", 12: "GROUP_CURSOR",
  14: "GROUP_ICON", 16: "VERSION", 17: "DLGINCLUDE", 19: "PLUGPLAY", 20: "VXD",
  21: "ANICURSOR", 22: "ANIICON", 23: "HTML", 24: "MANIFEST", 240: "DLGINIT", 241: "TOOLBAR",
};
export const RT = { ICON: 3, GROUP_ICON: 14, VERSION: 16, STRING: 6, MANIFEST: 24 };

export const typeName = (key) => (typeof key === "number" ? RT_NAME[key] || "TYPE_" + key : key);
const keyOf = (k) => (typeof k === "number" ? "i" + k : "s" + k);
const cmpKey = (a, b) => {
  const an = typeof a === "number", bn = typeof b === "number";
  if (an !== bn) return an ? -1 : 1;
  if (an) return a - b;
  const al = String(a).toLowerCase(), bl = String(b).toLowerCase();
  return al < bl ? -1 : al > bl ? 1 : 0;
};

/* ---------------- parse ---------------- */

export function parseResources(bytes, info) {
  if (!info || !info.dirs) return null;
  const dir = info.dirs.find((d) => d.index === 2);
  if (!dir || !dir.rva) return null;
  const base = info.rvaToOffset(dir.rva);
  if (base < 0 || base + 16 > bytes.length) return null;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const u16 = (o) => (o + 2 <= bytes.length ? dv.getUint16(o, true) : 0);
  const u32 = (o) => (o + 4 <= bytes.length ? dv.getUint32(o, true) : 0);
  const readName = (o) => {
    const n = u16(o);
    let s = "";
    for (let i = 0; i < n && o + 2 + i * 2 + 2 <= bytes.length; i++) s += String.fromCharCode(u16(o + 2 + i * 2));
    return s;
  };
  const keyAt = (field) => ((field & 0x80000000) ? readName(base + (field & 0x7fffffff)) : field >>> 0);

  const flat = [];
  const readDir = (off, depth, path, guard) => {
    if (depth > 4 || guard.n > 4000) return [];
    const named = u16(off + 12), ids = u16(off + 14);
    const total = Math.min(named + ids, 4096);
    const out = [];
    for (let i = 0; i < total; i++) {
      guard.n++;
      const eo = off + 16 + i * 8;
      if (eo + 8 > bytes.length) break;
      const key = keyAt(u32(eo));
      const off2 = u32(eo + 4);
      const sub = { key, name: typeName(key) };
      if (off2 & 0x80000000) {
        sub.subs = readDir(base + (off2 & 0x7fffffff), depth + 1, path.concat([key]), guard);
      } else {
        const de = base + off2;
        if (de + 16 > bytes.length) continue;
        const dataRVA = u32(de), size = u32(de + 4), codepage = u32(de + 8);
        const dOff = info.rvaToOffset(dataRVA);
        const okOff = dOff >= 0 && dOff < bytes.length;
        const leaf = {
          key, codepage, dataRVA, size,
          offset: okOff ? dOff : -1,
          bytes: okOff ? bytes.subarray(dOff, Math.min(dOff + size, bytes.length)) : new Uint8Array(0),
          path: path.concat([key]),
        };
        flat.push(leaf);
        sub.leaf = leaf;
      }
      out.push(sub);
    }
    return out;
  };

  const types = readDir(base, 0, [], { n: 0 });
  if (!flat.length) return null;
  /* leaves always carry a three-part path: type, name/id, language */
  flat.forEach((l) => {
    while (l.path.length < 3) l.path.push(1);
    if (l.path.length > 3) l.path = [l.path[0], l.path[1], l.path[l.path.length - 1]];
  });
  return { dirRVA: dir.rva, dirSize: dir.size, types, count: flat.length, flat };
}

export function leavesOf(res) {
  return (res.flat || []).map((l) => ({ path: l.path.slice(), codepage: l.codepage, bytes: l.bytes, size: l.size, offset: l.offset, dataRVA: l.dataRVA }));
}

export const leafKey = (path) => path.map(keyOf).join("/");

/* ---------------- build ---------------- */

export function buildResourceBlob(leaves, baseRVA) {
  const root = { entries: [], map: new Map() };
  leaves.forEach((leaf) => {
    let node = root;
    for (let d = 0; d < leaf.path.length; d++) {
      const k = leaf.path[d];
      const kk = keyOf(k);
      let e = node.map.get(kk);
      if (!e) {
        e = { key: k, node: null, leaf: null };
        node.map.set(kk, e);
        node.entries.push(e);
      }
      if (d === leaf.path.length - 1) e.leaf = leaf;
      else {
        if (!e.node) e.node = { entries: [], map: new Map() };
        node = e.node;
      }
    }
  });
  const sortNode = (n) => {
    n.entries.sort((a, b) => cmpKey(a.key, b.key));
    n.entries.forEach((e) => e.node && sortNode(e.node));
  };
  sortNode(root);

  const dirs = [];
  (function collect(n) { dirs.push(n); n.entries.forEach((e) => e.node && collect(e.node)); })(root);

  let off = 0;
  dirs.forEach((n) => { n.offset = off; off += 16 + 8 * n.entries.length; });
  const leafList = [];
  (function collectLeaves(n) {
    n.entries.forEach((e) => { if (e.leaf) leafList.push(e.leaf); else if (e.node) collectLeaves(e.node); });
  })(root);
  const leafInfo = new Map();
  leafList.forEach((l) => { leafInfo.set(l, { entryOffset: off }); off += 16; });
  leafList.forEach((l) => {
    off = align(off, 4);
    leafInfo.get(l).dataOffset = off;
    off += l.bytes.length;
  });
  off = align(off, 4);
  const nameOffsets = new Map();
  dirs.forEach((n) => n.entries.forEach((e) => {
    if (typeof e.key !== "string" || nameOffsets.has(e.key)) return;
    nameOffsets.set(e.key, off);
    off += 2 + e.key.length * 2;
    off = align(off, 2);
  }));
  const total = align(off, 4);

  const out = new Uint8Array(total);
  const dv = new DataView(out.buffer);
  dirs.forEach((n) => {
    const o = n.offset;
    dv.setUint32(o + 12, n.entries.filter((e) => typeof e.key === "string").length, true);
    dv.setUint32(o + 16 - 4, n.entries.filter((e) => typeof e.key === "number").length, true);
    n.entries.forEach((e, i) => {
      const eo = o + 16 + i * 8;
      const nameField = typeof e.key === "number" ? e.key >>> 0 : (0x80000000 | nameOffsets.get(e.key)) >>> 0;
      const offField = e.node ? (0x80000000 | e.node.offset) >>> 0 : leafInfo.get(e.leaf).entryOffset >>> 0;
      dv.setUint32(eo, nameField, true);
      dv.setUint32(eo + 4, offField, true);
    });
  });
  leafList.forEach((l) => {
    const info = leafInfo.get(l);
    const o = info.entryOffset;
    dv.setUint32(o, (baseRVA + info.dataOffset) >>> 0, true);
    dv.setUint32(o + 4, l.bytes.length, true);
    dv.setUint32(o + 8, l.codepage || 0, true);
    dv.setUint32(o + 12, 0, true);
    out.set(l.bytes, info.dataOffset);
  });
  nameOffsets.forEach((o, name) => {
    dv.setUint16(o, name.length, true);
    for (let i = 0; i < name.length; i++) dv.setUint16(o + 2 + i * 2, name.charCodeAt(i), true);
  });
  return out;
}

/* Rewrite the file's resource section from a leaf list.
   In place when the new tree fits the old section, otherwise a new section is
   appended and the resource directory is pointed at it. */
export function writeResources(bytes, info, leaves) {
  const resDir = info.dirs.find((d) => d.index === 2);
  if (!resDir || !resDir.rva) return { error: "noresdir" };
  const rsrc = info.sections.find((s) => resDir.rva >= s.va && resDir.rva < s.va + Math.max(s.vsize, s.rawSize))
    || info.sections.find((s) => /^\.rsrc/i.test(s.name));
  if (!rsrc) return { error: "nosection" };

  const probe = buildResourceBlob(leaves, 0);
  const size = probe.length;

  if (size <= rsrc.rawSize) {
    const out = new Uint8Array(bytes);
    const blob = buildResourceBlob(leaves, rsrc.va);
    out.fill(0, rsrc.rawPtr, Math.min(rsrc.rawPtr + rsrc.rawSize, out.length));
    out.set(blob, rsrc.rawPtr);
    setDirEntry(out, info, 2, rsrc.va, size);
    return { bytes: out, mode: "inplace", size, oldSize: rsrc.rawSize, newSectionVA: 0 };
  }

  const opt = info.peOffset + 24;
  const secTableOff = opt + info.optSize;
  const headerEnd = secTableOff + 40 * (info.numSections + 1);
  const firstRaw = Math.min(...info.sections.map((s) => s.rawPtr).filter((n) => n > 0));
  const headerLimit = Math.min(info.sizeOfHeaders, firstRaw);
  if (headerEnd > headerLimit) return { error: "noheaderroom", size, oldSize: rsrc.rawSize };

  const secAlign = info.sectionAlign || 0x1000;
  const fileAlign = info.fileAlign || 0x200;
  const maxEnd = Math.max(...info.sections.map((s) => s.va + Math.max(s.vsize, s.rawSize)));
  const newVA = align(maxEnd, secAlign);
  const rawPtr = align(bytes.length, fileAlign);
  const rawSize = align(size, fileAlign);
  const out = new Uint8Array(rawPtr + rawSize);
  out.set(bytes, 0);
  const blob = buildResourceBlob(leaves, newVA);
  out.set(blob, rawPtr);

  const so = secTableOff + 40 * info.numSections;
  const name = ".rsrc2";
  for (let i = 0; i < 8; i++) out[so + i] = i < name.length ? name.charCodeAt(i) : 0;
  const w32 = (o, v) => { out[o] = v & 0xff; out[o + 1] = (v >>> 8) & 0xff; out[o + 2] = (v >>> 16) & 0xff; out[o + 3] = (v >>> 24) & 0xff; };
  w32(so + 8, size);
  w32(so + 12, newVA);
  w32(so + 16, rawSize);
  w32(so + 20, rawPtr);
  w32(so + 24, 0);
  w32(so + 28, 0);
  out[so + 32] = 0; out[so + 33] = 0;
  out[so + 34] = 0; out[so + 35] = 0;
  w32(so + 36, 0x40000040);

  const coff = info.peOffset + 4;
  out[coff + 2] = (info.numSections + 1) & 0xff;
  out[coff + 3] = ((info.numSections + 1) >>> 8) & 0xff;
  w32(opt + 56, align(newVA + size, secAlign));
  setDirEntry(out, info, 2, newVA, size);
  return { bytes: out, mode: "newsection", size, oldSize: rsrc.rawSize, newSectionVA: newVA, sectionName: name };
}

function setDirEntry(out, info, index, rva, size) {
  const opt = info.peOffset + 24;
  const dirBase = opt + (info.is64 ? 112 : 96);
  const o = dirBase + index * 8;
  const w32 = (p, v) => { out[p] = v & 0xff; out[p + 1] = (v >>> 8) & 0xff; out[p + 2] = (v >>> 16) & 0xff; out[p + 3] = (v >>> 24) & 0xff; };
  w32(o, rva);
  w32(o + 4, size);
}

/* ---------------- version info ---------------- */

const utf16z = (s) => {
  const a = new Uint8Array((s.length + 1) * 2);
  const dv = new DataView(a.buffer);
  for (let i = 0; i < s.length; i++) dv.setUint16(i * 2, s.charCodeAt(i), true);
  return a;
};

function readUtf16(bytes, off, maxChars) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let s = "";
  for (let i = 0; i < maxChars; i++) {
    const o = off + i * 2;
    if (o + 2 > bytes.length) break;
    const c = dv.getUint16(o, true);
    if (!c) break;
    s += String.fromCharCode(c);
  }
  return s;
}

export function parseVersion(buf) {
  if (!buf || buf.length < 20) return null;
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const u16 = (o) => (o + 2 <= buf.length ? dv.getUint16(o, true) : 0);
  const u32 = (o) => (o + 4 <= buf.length ? dv.getUint32(o, true) : 0);

  const readNode = (o, limit) => {
    if (o + 6 > limit) return null;
    const wLength = u16(o), wValueLength = u16(o + 2), wType = u16(o + 4);
    if (wLength < 6) return null;
    let p = o + 6;
    let key = "";
    while (p + 2 <= Math.min(o + wLength, limit)) {
      const c = u16(p);
      p += 2;
      if (!c) break;
      key += String.fromCharCode(c);
    }
    p = align(p, 4);
    const valueBytes = wType === 1 ? wValueLength * 2 : wValueLength;
    const valueOff = p;
    const node = { key, wType, wValueLength, wLength, valueOff, valueBytes, children: [] };
    const childStart = align(valueOff + valueBytes, 4);
    const end = Math.min(o + wLength, limit);
    let c = childStart;
    let guard = 0;
    while (c + 6 <= end && guard++ < 400) {
      const child = readNode(c, end);
      if (!child) break;
      node.children.push(child);
      c = align(c + child.wLength, 4);
    }
    return node;
  };

  const root = readNode(0, buf.length);
  if (!root) return null;
  const fixed = root.valueBytes >= 52 ? buf.subarray(root.valueOff, root.valueOff + 52) : null;
  const sfi = root.children.find((c) => c.key === "StringFileInfo");
  const tables = (sfi ? sfi.children : []).map((t) => ({
    key: t.key,
    strings: t.children.map((s) => ({ key: s.key, value: readUtf16(buf, s.valueOff, s.wValueLength), node: s })),
  }));
  const vfi = root.children.find((c) => c.key === "VarFileInfo");
  const translations = [];
  (vfi ? vfi.children : []).forEach((v) => {
    if (v.key !== "Translation") return;
    for (let i = 0; i + 4 <= v.valueBytes; i += 4) translations.push({ lang: u16(v.valueOff + i), codepage: u16(v.valueOff + i + 2) });
  });
  return { root, fixed, tables, translations, blob: buf };
}

export function versionModel(parsed) {
  if (!parsed) return null;
  const f = parsed.fixed;
  const u32 = (o) => (f && o + 4 <= f.length ? f[o] | (f[o + 1] << 8) | (f[o + 2] << 16) | (f[o + 3] << 24) >>> 0 : 0);
  const fixed = {
    fileVersion: [u32(8) >>> 16, u32(8) & 0xffff, u32(12) >>> 16, u32(12) & 0xffff],
    productVersion: [u32(16) >>> 16, u32(16) & 0xffff, u32(20) >>> 16, u32(20) & 0xffff],
    raw: f ? Uint8Array.from(f) : null,
  };
  return { fixed, tables: parsed.tables, translations: parsed.translations };
}

function vnode(key, wType, wValueLength, valueBytes, children) {
  const kb = utf16z(key);
  let p = 6 + kb.length;
  p = align(p, 4);
  const valueOff = p;
  p = align(p + valueBytes.length, 4);
  const total = p + children.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  const dv = new DataView(out.buffer);
  dv.setUint16(0, total, true);
  dv.setUint16(2, wValueLength, true);
  dv.setUint16(4, wType, true);
  out.set(kb, 6);
  out.set(valueBytes, valueOff);
  let o = p;
  for (const c of children) { out.set(c, o); o += c.length; }
  return out;
}

export function buildVersion(model) {
  const fixed = model.fixed.raw ? Uint8Array.from(model.fixed.raw) : new Uint8Array(52);
  const dv = new DataView(fixed.buffer);
  const w32 = (o, v) => dv.setUint32(o, v >>> 0, true);
  const [f0, f1, f2, f3] = model.fixed.fileVersion;
  const [p0, p1, p2, p3] = model.fixed.productVersion;
  w32(8, ((f0 & 0xffff) << 16) | (f1 & 0xffff));
  w32(12, ((f2 & 0xffff) << 16) | (f3 & 0xffff));
  w32(16, ((p0 & 0xffff) << 16) | (p1 & 0xffff));
  w32(20, ((p2 & 0xffff) << 16) | (p3 & 0xffff));

  const tables = model.tables.map((t) => {
    const kids = t.strings.map((s) => vnode(s.key, 1, s.value.length + 1, utf16z(s.value), []));
    return vnode(t.key, 1, 0, new Uint8Array(0), kids);
  });
  const sfi = vnode("StringFileInfo", 1, 0, new Uint8Array(0), tables);
  const trans = new Uint8Array(model.translations.length * 4);
  const tdv = new DataView(trans.buffer);
  model.translations.forEach((t, i) => { tdv.setUint16(i * 4, t.lang, true); tdv.setUint16(i * 4 + 2, t.codepage, true); });
  const vfi = vnode("VarFileInfo", 1, 0, new Uint8Array(0), [vnode("Translation", 0, trans.length, trans, [])]);
  return vnode("VS_VERSION_INFO", 0, 52, fixed, [sfi, vfi]);
}

/* ---------------- icons ---------------- */

const isPng = (b) => b.length > 8 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47;

export function parseIco(buf) {
  if (!buf || buf.length < 6) return null;
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  if (dv.getUint16(0, true) !== 0 || (dv.getUint16(2, true) !== 1 && dv.getUint16(2, true) !== 2)) return null;
  const count = dv.getUint16(4, true);
  const images = [];
  for (let i = 0; i < count; i++) {
    const o = 6 + i * 16;
    if (o + 16 > buf.length) break;
    const w = dv.getUint8(o) || 256;
    const h = dv.getUint8(o + 1) || 256;
    const colors = dv.getUint8(o + 2);
    let planes = dv.getUint16(o + 4, true);
    let bpp = dv.getUint16(o + 6, true);
    const size = dv.getUint32(o + 8, true);
    const off = dv.getUint32(o + 12, true);
    if (off + size > buf.length || size === 0) continue;
    const bytes = buf.subarray(off, off + size);
    if (isPng(bytes)) { planes = planes || 1; bpp = bpp || 32; }
    images.push({ w, h, colors, planes: planes || 1, bpp: bpp || 32, size, bytes });
  }
  return images.length ? { images } : null;
}

export function buildIco(images) {
  const n = images.length;
  const head = 6 + 16 * n;
  const total = head + images.reduce((a, i) => a + i.bytes.length, 0);
  const out = new Uint8Array(total);
  const dv = new DataView(out.buffer);
  dv.setUint16(0, 0, true);
  dv.setUint16(2, 1, true);
  dv.setUint16(4, n, true);
  let off = head;
  images.forEach((im, i) => {
    const o = 6 + i * 16;
    dv.setUint8(o, im.w >= 256 ? 0 : im.w);
    dv.setUint8(o + 1, im.h >= 256 ? 0 : im.h);
    dv.setUint8(o + 2, im.colors || 0);
    dv.setUint8(o + 3, 0);
    dv.setUint16(o + 4, im.planes || 1, true);
    dv.setUint16(o + 6, im.bpp || 32, true);
    dv.setUint32(o + 8, im.bytes.length, true);
    dv.setUint32(o + 12, off, true);
    out.set(im.bytes, off);
    off += im.bytes.length;
  });
  return out;
}

export function parseGroup(buf) {
  if (!buf || buf.length < 6) return null;
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const count = dv.getUint16(4, true);
  const images = [];
  for (let i = 0; i < count; i++) {
    const o = 6 + i * 14;
    if (o + 14 > buf.length) break;
    images.push({
      w: dv.getUint8(o) || 256, h: dv.getUint8(o + 1) || 256, colors: dv.getUint8(o + 2),
      planes: dv.getUint16(o + 4, true), bpp: dv.getUint16(o + 6, true),
      size: dv.getUint32(o + 8, true), id: dv.getUint16(o + 12, true),
    });
  }
  return { images };
}

export function buildGroup(images) {
  const out = new Uint8Array(6 + 14 * images.length);
  const dv = new DataView(out.buffer);
  dv.setUint16(0, 0, true);
  dv.setUint16(2, 1, true);
  dv.setUint16(4, images.length, true);
  images.forEach((im, i) => {
    const o = 6 + i * 14;
    dv.setUint8(o, im.w >= 256 ? 0 : im.w);
    dv.setUint8(o + 1, im.h >= 256 ? 0 : im.h);
    dv.setUint8(o + 2, im.colors || 0);
    dv.setUint8(o + 3, 0);
    dv.setUint16(o + 4, im.planes || 1, true);
    dv.setUint16(o + 6, im.bpp || 32, true);
    dv.setUint32(o + 8, im.bytes.length, true);
    dv.setUint16(o + 12, im.id, true);
  });
  return out;
}

/* Pull the icon groups out of a parsed resource tree, with their images resolved. */
export function iconGroups(res) {
  const leaves = leavesOf(res);
  const icons = new Map();
  leaves.forEach((l) => {
    if (l.path[0] !== RT.ICON) return;
    icons.set(l.path[1] + "@" + l.path[2], l);
  });
  const groups = [];
  leaves.forEach((l) => {
    if (l.path[0] !== RT.GROUP_ICON) return;
    const g = parseGroup(l.bytes);
    if (!g) return;
    const images = g.images.map((im) => {
      const leaf = icons.get(im.id + "@" + l.path[2]) || icons.get(im.id + "@1033") || [...icons.entries()].find(([k]) => k.startsWith(im.id + "@"))?.[1];
      return { ...im, leaf };
    });
    groups.push({ path: l.path, id: l.path[1], lang: l.path[2], images, leaf: l });
  });
  return groups;
}

export function versionLeaf(res) {
  const leaves = leavesOf(res);
  return leaves.find((l) => l.path[0] === RT.VERSION) || null;
}

/* Version keys Windows shows in the file properties dialog, in order. */
export const VERSION_ORDER = [
  "CompanyName", "FileDescription", "FileVersion", "InternalName",
  "LegalCopyright", "OriginalFilename", "ProductName", "ProductVersion", "Comments",
];

/* ask.js — one sentence, one real operation.

   The desk runs in a static page: no server, no model download, no network.
   So this is not a cloud AI and it does not pretend to be one. It is a command
   engine: a fixed list of operations the desk can really carry out, each with
   the words he actually uses for it (Egyptian Arabic first, English too), and a
   parser that maps one sentence onto exactly one of them or says it does not
   understand. Nothing here invents an action.

   Pure: no DOM, no network, no globals. The same file runs under node.

   Two halves:
     1. parse(text)  -> what he asked for, as data
     2. the byte work -> binary XML string pools, resources.arsc, classes.dex
   The desk in re.js owns the state, the plan card and the apply. */

/* ---------------- text: normalise, then read ---------------- */

const AR_CHAR = { "أ": "ا", "إ": "ا", "آ": "ا", "ٱ": "ا", "ى": "ي", "ئ": "ي", "ؤ": "و", "ة": "ه" };
const DROP = /[\u0610-\u061A\u064B-\u065F\u0670\u06D6-\u06ED\u0640]/;
const PUNCT = /[«»"'`()[\]{}؛,؟?؛:!…\-–—|\\/]+/;

/* A normalised copy plus a map back to the original index, so a value the user
   typed (an app name, a replacement word) keeps its own spelling and case. */
export function normMap(text) {
  const raw = String(text == null ? "" : text);
  let s = "";
  const map = [];
  for (let i = 0; i < raw.length; i++) {
    let ch = raw[i];
    if (DROP.test(ch)) continue;
    if (PUNCT.test(ch)) { s += " "; map.push(i); continue; }
    if (AR_CHAR[ch]) ch = AR_CHAR[ch];
    ch = ch.toLowerCase();
    s += ch;
    map.push(i);
  }
  s = s.replace(/\s+/g, " ").trim();
  /* trimming shifted nothing at the front unless we trimmed spaces there */
  let lead = 0;
  while (lead < map.length && /\s/.test(raw[map[lead]] || " ")) lead++;
  const m2 = map.slice(lead, lead + s.length);
  return { s, map: m2, raw };
}

export function norm(text) {
  return normMap(text).s;
}

const has = (s, words) => words.some((w) => s.indexOf(w) >= 0);
const word = (s, w) => (" " + s + " ").indexOf(" " + w + " ") >= 0;

function lastIndexOfWord(s, list) {
  let best = -1, bestW = "";
  for (const w of list) {
    const p = s.lastIndexOf(" " + w + " ");
    if (p > best) { best = p; bestW = w; }
  }
  if (best < 0) {
    for (const w of list) {
      if (w.length < 3) continue;
      const p = s.lastIndexOf(w);
      if (p > best) { best = p; bestW = w; }
    }
    if (best >= 0) return { at: best, len: bestW.length };
    return null;
  }
  return { at: best + 1, len: bestW.length };
}

/* ---------------- the words he uses ---------------- */

const W = {
  change: ["غير", "غيره", "غيرها", "بدل", "بدله", "استبدل", "حول", "خلي", "خليها", "عمل", "اعمل", "اضبط", "ظبط", "عدل", "تعديل",
    "set", "change", "edit", "make", "rename", "replace", "swap", "update"],
  remove: ["شيل", "اشيل", "شل", "امسح", "احذف", "حذف", "الغي", "الغاء", "ازال", "ازاله", "اطفي", "عطل",
    "remove", "delete", "drop", "disable", "off", "strip"],
  appName: ["اسم التطبيق", "اسم التطبي", "اسم البرنامج", "اسم الابلكيشن", "اسم الابليكيشن", "اسم الابليكشن", "اسم الاب",
    "الاسم اللي بيظهر", "الاسم اللي ب يظهر", "app name", "application name", "label", "الاسم"],
  versionName: ["النسخه", "نسخه", "الاصدار", "اصدار", "versionname", "version name", "فيرجن", "version", "رقم النسخه", "رقم الاصدار"],
  versionCode: ["versioncode", "version code", "كود النسخه", "كود الاصدار", "رقم البيلد", "build number", "build"],
  perm: ["اذن", "الاذن", "اذونات", "الاذونات", "صلاحيه", "صلاحيات", "permission", "permissions", "perm", "برمشن"],
  text: ["كلمه", "الكلمه", "نص", "النص", "جمله", "كلام", "string", "text", "word"],
  gate: ["ترخيص", "الترخيص", "ترخيصه", "تفعيل", "كراك", "license", "licence", "trial", "تجربه", "ديمو", "demo",
    "سيريال", "serial", "اشتراك", "subscription", "جيت", "gate", "unlock", "شرط", "فيتشر", "feature", "قفل"],
  icon: ["ايقونه", "الايقونه", "ايقون", "icon", "لوجو", "logo", "شعار", "صوره التطبيق", "الصوره"],
  nop: ["nop", "نوب", "نداء", "call", "كول", "باتش", "patch", "تخطي", "bypass"],
  hex: ["بايت", "بايتات", "bytes", "hex", "هيكس", "الكود", "اكتب", "حط"],
  question: ["ايه", "إيه", "كام", "اذكر", "قولي", "قولى", "اشرح", "وضح", "مين", "فين", "اعرض", "عرض", "بيسال", "بيسأل",
    "بيطلب", "بيحتاج", "معلومات", "what", "how", "list", "describe", "explain", "show", "tell"],
  addr: /0x[0-9a-f]{1,12}|\b[0-9a-f]{4,}\b/,
};

/* Arabic permission words -> the part of the Android permission name they mean */
const PERM_WORDS = [
  [["كاميرا", "كاميره", "camera"], "CAMERA"],
  [["انترنت", "نت", "internet"], "INTERNET"],
  [["موقع", "لوكيشن", "location", "gps", "جي بي اس", "مكان"], "LOCATION"],
  [["ميكروفون", "مايك", "صوت", "audio", "تسجيل", "ريكورد", "record"], "RECORD_AUDIO"],
  [["جهات الاتصال", "جهات", "كونتاكت", "contacts", "contact"], "CONTACTS"],
  [["رسايل", "رسائل", "sms", "اس ام اس", "messages", "ماسدج"], "SMS"],
  [["تخزين", "ملفات", "storage", "files", "ستوريج", "ذاكره", "فايل"], "STORAGE"],
  [["تليفون", "اتصال", "phone", "call", "كول"], "PHONE"],
  [["بلوتوث", "bluetooth"], "BLUETOOTH"],
  [["واي فاي", "wifi", "wi-fi", "شبكه"], "WIFI"],
  [["تقويم", "calendar"], "CALENDAR"],
  [["فلاش", "flash", "light", "كشاف"], "FLASHLIGHT"],
  [["اهتزاز", "فيبرا", "vibrat"], "VIBRATE"],
  [["حزم", "install", "تثبيت", "باكدج"], "INSTALL"],
  [["حساب", "account", "اكونت"], "ACCOUNT"],
  [["صحه", "health"], "HEALTH"],
  [["كاميرا ويب", "webcam"], "CAMERA"],
];

function permWord(s) {
  for (const [words, tag] of PERM_WORDS) if (has(s, words)) return tag;
  return null;
}

/* ---------------- one sentence -> one operation ---------------- */

const OPS = [
  { op: "version_code", label: { ar: "كود النسخة", en: "version code" } },
  { op: "version_name", label: { ar: "اسم النسخة", en: "version name" } },
  { op: "app_name", label: { ar: "اسم التطبيق", en: "app name" } },
  { op: "perm_remove", label: { ar: "شيل إذن", en: "remove a permission" } },
  { op: "string_replace", label: { ar: "بدّل نص", en: "replace a string" } },
  { op: "gate_flip", label: { ar: "شرط الترخيص", en: "the licence check" } },
  { op: "icon", label: { ar: "الأيقونة", en: "the icon" } },
  { op: "nop", label: { ar: "nop على عنوان", en: "nop at an address" } },
  { op: "patch_bytes", label: { ar: "بايتات على عنوان", en: "patch bytes at an address" } },
];

const labelOf = (op) => (OPS.find((o) => o.op === op) || { label: { ar: op, en: op } }).label;

function findAddr(s) {
  const m = s.match(/0x[0-9a-f]{1,12}/);
  if (m) return parseInt(m[0].slice(2), 16);
  return null;
}

function findHexBytes(s) {
  /* a run of hex pairs: 90 90 90, or 909090, after a hex verb */
  const m = s.match(/(?:^| )((?:[0-9a-f]{2} ){1,}[0-9a-f]{2})(?: |$)/);
  if (m) {
    const parts = m[1].trim().split(" ");
    if (parts.length >= 1 && parts.every((x) => /^[0-9a-f]{2}$/.test(x))) return parts.map((x) => parseInt(x, 16));
  }
  const m2 = s.match(/(?:^| )([0-9a-f]{4,})(?: |$)/);
  if (m2 && !/^0x/.test(m2[1]) && m2[1].length % 2 === 0 && /^[0-9a-f]+$/.test(m2[1]) && m2[1].length <= 32) {
    const out = [];
    for (let i = 0; i < m2[1].length; i += 2) out.push(parseInt(m2[1].substr(i, 2), 16));
    return out;
  }
  return null;
}

/* the value after the last "to" connector: "لـ X", "ل X", "الي X", "to X", "= X" */
const CONNECTORS = ["لـ", "ل", "الى", "الي", "بـ", "ب", "to", "as", "with", "=", "يبقي", "يبقى", "بقى", "باسم"];

function valueAfter(nm, conns) {
  const hit = lastIndexOfWord(nm.s, conns);
  if (!hit) return null;
  const from = hit.at + hit.len;
  if (from >= nm.map.length) return null;
  return nm.raw.slice(nm.map[from]).trim();
}

/* the "to" side of a replacement: "بـ", "لـ", "بكلمة", "لكلمة", "to", "=" */
function findConnector(s) {
  const pats = [
    / (ب|ل)(كلمه|نص|جمله|كلام|string|text|word) /g,
    / (ل|الى|الي|to|with|=) /g,
    / (ب) /g,
  ];
  let best = null;
  for (const re of pats) {
    re.lastIndex = 0;
    let m;
    const padded = " " + s + " ";
    while ((m = re.exec(padded))) {
      const at = m.index;
      const len = m[0].length - 2;
      if (!best || at > best.at) best = { at, len };
    }
  }
  return best;
}

function valueBetween(nm, verbEnd, connStart) {
  if (connStart <= verbEnd) return null;
  const a = nm.map[verbEnd], b = nm.map[connStart];
  return nm.raw.slice(a, b).trim();
}

const FILLER = new Set([
  "كلمه", "الكلمه", "نص", "النص", "جمله", "كلام", "string", "text", "word", "اللي", "اسمها", "الاسم",
  "المكتوب", "من", "ال", "اذن", "الاذن", "صلاحيه", "permission", "permissions", "perm",
  "اسمه", "اسمها", "باسم", "كلها", "كل", "جميع", "all",
  "بقى", "يبقى", "يبقي", "الى", "الي", "ل", "ب",
]);

/* filler words come off the ends, matched in their normalised form so the
   value keeps the spelling and the case he typed */
function stripFiller(v) {
  const words = String(v || "").trim().split(/\s+/).filter(Boolean);
  while (words.length && FILLER.has(norm(words[0]))) words.shift();
  while (words.length && FILLER.has(norm(words[words.length - 1]))) words.pop();
  return words.join(" ").replace(/^["'«]+|["'»]+$/g, "").trim();
}

function firstQuoted(raw) {
  const m = raw.match(/["«]([^"»]{1,120})["»]/);
  return m ? m[1].trim() : null;
}

function lastNumber(raw) {
  const all = raw.match(/\d+(?:[._]\d+)*/g);
  return all ? all[all.length - 1].replace(/_/g, ".") : null;
}

export function parse(text) {
  const nm = normMap(text);
  const s = nm.s;
  if (!s) return { kind: "unknown", text: String(text || "") };

  const cands = [];
  const add = (op, score, params) => cands.push({ op, score, params: params || {} });

  const addr = findAddr(s);
  const hexBytes = findHexBytes(s);
  const wantNop = has(s, W.nop);
  const changeVerb = has(s, W.change);
  const removeVerb = has(s, W.remove);
  const asking = has(s, W.question) || /^(ايه|إيه|what)/.test(s);

  /* --- bytes at an address: only when an address is actually there --- */
  if (addr !== null && (wantNop || hexBytes || has(s, W.hex))) {
    if (wantNop && !hexBytes) add("nop", 9, { addr });
    else if (hexBytes) add("patch_bytes", 9, { addr, bytes: hexBytes });
    else add("nop", 8, { addr });
  } else if (addr === null && (wantNop || has(s, W.hex)) && !asking) {
    /* "nop النداء" with no address: still a real intent, resolved by name */
    add("nop", 5, { addr: null });
  }

  /* --- version code --- */
  if (has(s, W.versionCode)) {
    const n = lastNumber(nm.raw);
    add("version_code", 8, { value: n === null ? null : parseInt(n, 10) });
  } else if (has(s, W.versionName)) {
    const n = lastNumber(nm.raw);
    add("version_name", 7, { value: n });
  }

  /* --- app name --- */
  if (has(s, W.appName)) {
    const q = firstQuoted(nm.raw);
    const v = q || valueAfter(nm, CONNECTORS);
    const clean = stripFiller(v);
    if (clean && !/^\d+(\.\d+)*$/.test(clean)) add("app_name", 7, { value: clean });
    else if (!asking) add("app_name", 4, { value: null });
  }

  /* --- permission --- */
  if (has(s, W.perm) && !has(s, W.versionName)) {
    const q = firstQuoted(nm.raw);
    const raw = q || valueAfter(nm, W.remove.concat(W.change)) || "";
    const target = stripFiller(raw).replace(/\s+/g, " ");
    const tag = permWord(s);
    const tn = norm(target);
    const every = !tn || /(^| )(الاذونات|اذونات|الصلاحيات|صلاحيات|permissions|اذون|permission)( |$)/.test(tn) ||
      /(^| )(كل|كلها|جميع|all)( |$)/.test(norm(s));
    if (target || tag || every) add("perm_remove", 8, { target: every ? "" : target, tag: every ? null : tag, all: every });
  }

  /* --- find and replace a string --- */
  const named = has(s, W.appName) || has(s, W.versionName) || has(s, W.versionCode) || has(s, W.perm) || has(s, W.icon);
  if (!has(s, W.text) && changeVerb && !named) {
    /* "بدل trial بـ full": no word like كلمة, but two values and a connector */
    const verb = lastIndexOfWord(s, W.change);
    const conn = findConnector(s);
    if (verb && conn && conn.at > verb.at) {
      const from = stripFiller(valueBetween(nm, verb.at + verb.len, conn.at));
      const at = conn.at + conn.len;
      const to = at < nm.map.length ? stripFiller(nm.raw.slice(nm.map[at])) : null;
      if (from && to) add("string_replace", 6, { from, to });
    }
  }
  if (has(s, W.text)) {
    const q = (nm.raw.match(/["«]([^"»]{1,120})["»]/g) || []).map((x) => x.slice(1, -1).trim());
    let from = null, to = null;
    if (q.length >= 2) { from = q[0]; to = q[1]; }
    else {
      const verb = lastIndexOfWord(s, W.change.concat(W.remove));
      const conn = findConnector(s);
      if (verb && conn && conn.at > verb.at) {
        from = stripFiller(valueBetween(nm, verb.at + verb.len, conn.at));
        const at = conn.at + conn.len;
        to = at < nm.map.length ? stripFiller(nm.raw.slice(nm.map[at])) : null;
      }
    }
    if (from && to) add("string_replace", 10, { from, to });
    else if (from) add("string_replace", 4, { from, to: null });
  }

  /* --- the licence / feature gate --- */
  if (has(s, W.gate)) add("gate_flip", 6, { mode: removeVerb ? "nop" : changeVerb ? "flip" : "nop" });

  /* --- the icon --- */
  if (has(s, W.icon)) add("icon", 7, {});

  /* --- questions --- */
  if (asking && !cands.length) {
    let q = "what";
    if (has(s, ["اذونات", "permission", "بيطلب", "بيسال", "صلاحيات"])) q = "perms";
    else if (has(s, ["نسخه", "اصدار", "version"])) q = "version";
    else if (has(s, ["حجم", "size", "ميجا"])) q = "size";
    else if (has(s, ["كلاس", "دوال", "class", "method", "functions"])) q = "classes";
    else if (has(s, ["باكدج", "package", "حزمه"])) q = "package";
    else if (has(s, ["موقع", "موقعه", "امضاء", "sign", "signature", "توقيع"])) q = "sign";
    else if (has(s, ["فيه", "جواه", "محتوى", "مدخلات", "entries", "سكاشن", "sections", "داخل"])) q = "contents";
    return { kind: "answer", question: q, text: nm.raw };
  }

  if (!cands.length) return { kind: "unknown", text: nm.raw };

  cands.sort((a, b) => b.score - a.score);
  const top = cands[0];
  const second = cands.find((c) => c.op !== top.op && c.score >= 5);
  const ties = second && top.score - second.score <= 1
    ? cands.filter((c) => c.op === top.op || c.op === second.op)
    : [];
  if (ties.length) {
    const seen = new Set();
    const choices = [top].concat(ties).filter((c) => (seen.has(c.op) ? false : (seen.add(c.op), true)));
    return {
      kind: "ambiguous",
      text: nm.raw,
      choices: choices.map((c) => ({ op: c.op, params: c.params, label: labelOf(c.op) })),
    };
  }
  return { kind: "op", op: top.op, params: top.params, text: nm.raw, alternatives: cands.slice(1, 3).map((c) => c.op) };
}

/* what the desk understands, for the honest "I did not get that" answer */
export const HELP = [
  { op: "app_name", ar: "غيّر اسم التطبيق", en: "change the app name", exAr: "غيّر اسم التطبيق لـ MyApp", exEn: "change the app name to MyApp" },
  { op: "version_name", ar: "غيّر اسم النسخة", en: "change the version name", exAr: "خلي النسخة 2.4.1", exEn: "set the version to 2.4.1" },
  { op: "version_code", ar: "غيّر كود النسخة", en: "change the version code", exAr: "غير كود النسخة ل 42", exEn: "set the version code to 42" },
  { op: "perm_remove", ar: "شيل إذن من المانيفست", en: "remove a permission", exAr: "شيل إذن الكاميرا", exEn: "remove the camera permission" },
  { op: "string_replace", ar: "بدّل كلمة بكلمة", en: "replace a word", exAr: "بدّل كلمة trial بكلمة full", exEn: "replace trial with full" },
  { op: "gate_flip", ar: "شيل أو اقلب شرط الترخيص", en: "remove or flip the licence check", exAr: "شيل شرط الترخيص", exEn: "remove the licence check" },
  { op: "icon", ar: "غيّر الأيقونة", en: "change the icon", exAr: "غيّر الأيقونة", exEn: "change the icon" },
  { op: "nop", ar: "nop لنداء على عنوان", en: "nop a call at an address", exAr: "اعمل nop عند 0x140001000", exEn: "nop at 0x140001000" },
  { op: "patch_bytes", ar: "اكتب بايتات على عنوان", en: "write bytes at an address", exAr: "اكتب 90 90 عند 0x1000", exEn: "write 90 90 at 0x1000" },
  { op: "answer", ar: "سؤال عن الملف", en: "a question about the file", exAr: "إيه الأذونات اللي بيطلبها؟", exEn: "what permissions does it ask for?" },
];

export { labelOf };

/* ================= byte work: binary XML, resources.arsc, dex =================
   Everything below takes bytes in and hands new bytes back. No state. */

function u16(b, o) { return (b[o] | (b[o + 1] << 8)) >>> 0; }
function u32(b, o) { return ((b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0); }
function put16(b, o, v) { b[o] = v & 255; b[o + 1] = (v >>> 8) & 255; }
function put32(b, o, v) { b[o] = v & 255; b[o + 1] = (v >>> 8) & 255; b[o + 2] = (v >>> 16) & 255; b[o + 3] = (v >>> 24) & 255; }

const dec = (bytes) => (typeof TextDecoder !== "undefined" ? new TextDecoder("utf-8").decode(bytes) : Array.from(bytes).map((c) => String.fromCharCode(c)).join(""));
const enc = (s) => (typeof TextEncoder !== "undefined" ? new TextEncoder().encode(s) : Uint8Array.from(Array.from(s).map((c) => c.charCodeAt(0) & 255)));

function readOneString(b, off, utf8Flag) {
  if (utf8Flag) {
    let p = off, n = b[p++];
    if (n & 0x80) n = ((n & 0x7f) << 8) | b[p++];
    let m = b[p++];
    if (m & 0x80) m = ((m & 0x7f) << 8) | b[p++];
    return dec(b.subarray(p, p + m));
  }
  let p = off, n = u16(b, p); p += 2;
  if (n & 0x8000) { n = ((n & 0x7fff) << 16) | u16(b, p); p += 2; }
  let s = "";
  for (let k = 0; k < n; k++) s += String.fromCharCode(u16(b, p + k * 2));
  return s;
}

function readPool(b, start) {
  const headerSize = u16(b, start + 2);
  const size = u32(b, start + 4);
  const count = u32(b, start + 8);
  const flags = u32(b, start + 16);
  const stringsStart = u32(b, start + 20);
  const utf8Flag = !!(flags & 0x100);
  const offsets = [];
  for (let i = 0; i < count; i++) offsets.push(u32(b, start + headerSize + i * 4));
  const base = start + stringsStart;
  const strings = [];
  for (let i = 0; i < count; i++) strings.push(readOneString(b, base + offsets[i], utf8Flag));
  return { start, headerSize, size, count, flags, stringsStart, utf8: utf8Flag, offsets, strings };
}

/* a UTF-8 string pool chunk, sized and padded like aapt writes it */
export function buildPool(strings) {
  const parts = [];
  const offsets = [];
  let cur = 0;
  for (const s of strings) {
    const bytes = enc(s);
    const u16len = s.length;
    const head = [];
    if (u16len > 0x7f) head.push(((u16len >> 8) & 0x7f) | 0x80, u16len & 0xff);
    else head.push(u16len);
    if (bytes.length > 0x7f) head.push(((bytes.length >> 8) & 0x7f) | 0x80, bytes.length & 0xff);
    else head.push(bytes.length);
    const rec = new Uint8Array(head.length + bytes.length + 1);
    rec.set(head, 0);
    rec.set(bytes, head.length);
    rec[rec.length - 1] = 0;
    parts.push(rec);
    offsets.push(cur);
    cur += rec.length;
  }
  const headerSize = 28;
  const stringsStart = headerSize + strings.length * 4;
  const pad = (4 - ((stringsStart + cur) % 4)) % 4;
  const size = stringsStart + cur + pad;
  const out = new Uint8Array(size);
  put16(out, 0, 0x0001);
  put16(out, 2, headerSize);
  put32(out, 4, size);
  put32(out, 8, strings.length);
  put32(out, 12, 0);
  put32(out, 16, 0x100);
  put32(out, 20, stringsStart);
  put32(out, 24, 0);
  offsets.forEach((o, i) => put32(out, headerSize + i * 4, o));
  let p = stringsStart;
  for (const rec of parts) { out.set(rec, p); p += rec.length; }
  return out;
}

/* ---- AndroidManifest.xml (binary XML) ---- */

export function axmlScan(b) {
  if (!b || b.length < 8 || u16(b, 0) !== 0x0003) return null;
  const pool = readPool(b, u16(b, 2));
  const records = [];
  let p = u16(b, 2) + pool.size;
  while (p + 8 <= b.length) {
    const type = u16(b, p), hs = u16(b, p + 2), size = u32(b, p + 4);
    if (size < 8 || p + size > b.length) break;
    if (type === 0x0102) {
      const nsIdx = u32(b, p + 16), nameIdx = u32(b, p + 20);
      const attrStart = u16(b, p + 24), attrSize = u16(b, p + 26), attrCount = u16(b, p + 28);
      const attrs = [];
      for (let i = 0; i < attrCount; i++) {
        const a = p + 16 + attrStart + i * attrSize;
        attrs.push({ off: a, nsIdx: u32(b, a), nameIdx: u32(b, a + 4), rawIdx: u32(b, a + 8), type: b[a + 15], data: u32(b, a + 16) });
      }
      records.push({ type, off: p, size, nsIdx, nameIdx, attrStart, attrSize, attrCount, attrs, name: pool.strings[nameIdx] || "" });
    } else {
      records.push({ type, off: p, size });
    }
    p += size;
  }
  /* element ranges, so one element can be dropped whole */
  const stack = [];
  records.forEach((r) => {
    if (r.type === 0x0102) { r.parent = stack.length ? stack[stack.length - 1] : null; stack.push(r); }
    else if (r.type === 0x0103 && stack.length) { const open = stack.pop(); open.endOff = r.off + r.size; }
  });
  return { pool, records, strings: pool.strings };
}

const ANDROID_NS = "http://schemas.android.com/apk/res/android";

export function axmlFind(scan, name, parent) {
  return scan.records.filter((r) => r.type === 0x0102 && r.name === name && (!parent || r.parent === parent));
}

export function axmlAttr(scan, el, attrName) {
  if (!el) return null;
  for (const a of el.attrs) {
    const ns = scan.strings[a.nsIdx] || "";
    const nm = scan.strings[a.nameIdx] || "";
    if (nm === attrName && (ns === ANDROID_NS || ns === "")) return a;
  }
  return null;
}

/* replace strings by index in the pool, keeping every record byte for byte.
   The pool may grow: the records only hold indices, never byte offsets. */
export function axmlSetStrings(bytes, changes) {
  const scan = axmlScan(bytes);
  if (!scan) return null;
  const strings = scan.pool.strings.slice();
  let n = 0;
  for (const [i, v] of changes) {
    if (i >= 0 && i < strings.length) { strings[i] = v; n++; }
  }
  if (!n) return null;
  const pool = buildPool(strings);
  const head = bytes.subarray(0, scan.pool.start);
  const rest = bytes.subarray(scan.pool.start + scan.pool.size);
  const total = head.length + pool.length + rest.length;
  const out = new Uint8Array(total);
  out.set(head, 0);
  out.set(pool, head.length);
  out.set(rest, head.length + pool.length);
  put16(out, 0, 0x0003);
  put16(out, 2, 8);
  put32(out, 4, total);
  return out;
}

/* an int attribute (versionCode) is four bytes in place: no pool, no rebuild */
export function axmlSetAttrInt(bytes, attr, value) {
  const out = new Uint8Array(bytes);
  out[attr.off + 14] = 0;
  out[attr.off + 15] = 0x10;
  put32(out, attr.off + 8, 0xffffffff);
  put32(out, attr.off + 16, value >>> 0);
  return out;
}

/* drop one element and its children; the chunk size follows */
export function axmlDropElement(bytes, el) {
  if (!el || el.endOff === undefined) return null;
  const cut = el.endOff - el.off;
  const out = new Uint8Array(bytes.length - cut);
  out.set(bytes.subarray(0, el.off), 0);
  out.set(bytes.subarray(el.endOff), el.off);
  put32(out, 4, out.length);
  return out;
}

/* ---- resources.arsc ---- */

export function arscScan(b) {
  if (!b || b.length < 12 || u16(b, 0) !== 0x0002) return null;
  const headerSize = u16(b, 2);
  const total = u32(b, 4);
  let p = headerSize;
  let pool = null;
  const chunks = [];
  const end = Math.min(total || b.length, b.length);
  while (p + 8 <= end) {
    const type = u16(b, p), size = u32(b, p + 4);
    if (size < 8) break;
    chunks.push({ type, off: p, size });
    if (!pool && type === 0x0001) pool = readPool(b, p);
    p += size;
  }
  return { headerSize, total, chunks, pool, strings: pool ? pool.strings : [] };
}

export function arscSetStrings(bytes, changes) {
  const scan = arscScan(bytes);
  if (!scan || !scan.pool) return null;
  const strings = scan.pool.strings.slice();
  let n = 0;
  for (const [i, v] of changes) {
    if (i >= 0 && i < strings.length) { strings[i] = v; n++; }
  }
  if (!n) return null;
  const pool = buildPool(strings);
  const head = bytes.subarray(0, scan.pool.start);
  const rest = bytes.subarray(scan.pool.start + scan.pool.size);
  const total = head.length + pool.length + rest.length;
  const out = new Uint8Array(total);
  out.set(head, 0);
  out.set(pool, head.length);
  out.set(rest, head.length + pool.length);
  put32(out, 4, total);
  return out;
}

/* a resource id -> the global string-pool index it points at, if it points at
   a string. This is how "@ref/0x7f0f0001" becomes the real app name or the
   real icon file inside the APK. */
export function arscResolve(b, resId, depth) {
  const scan = arscScan(b);
  if (!scan) return null;
  const hop = depth || 0;
  const pkgId = (resId >>> 24) & 0xff, typeId = (resId >>> 16) & 0xff, entryIdx = resId & 0xffff;
  for (const ch of scan.chunks) {
    if (ch.type !== 0x0200) continue;
    const pkg = ch.off;
    const id = u32(b, pkg + 8);
    if (id !== pkgId) continue;
    const headerSize = u16(b, pkg + 2);
    const size = u32(b, pkg + 4);
    let p = pkg + headerSize;
    const endPkg = pkg + size;
    while (p + 8 <= endPkg) {
      const type = u16(b, p), tsize = u32(b, p + 4);
      if (tsize < 8) break;
      if (type === 0x0201) {
        const idB = b[p + 8];
        if (idB === typeId) {
          const entryCount = u32(b, p + 12);
          const entriesStart = u32(b, p + 16);
          const cfgSize = u32(b, p + 20);
          const offsBase = p + 20 + cfgSize;
          if (entryIdx < entryCount) {
            const eo = u32(b, offsBase + entryIdx * 4);
            if (eo !== 0xffffffff) {
              const e = p + entriesStart + eo;
              const esize = u16(b, e);
              const flags = u16(b, e + 2);
              const vOff = e + esize;
              const dtype = b[vOff + 3];
              const data = u32(b, vOff + 4);
              if (dtype === 0x01 && hop < 4) {
                const next = arscResolve(b, data, hop + 1);
                if (next) return next;
              }
              return { typeId, entryIdx, dtype, data, stringIndex: dtype === 0x03 ? data : -1, configSize: cfgSize };
            }
          }
        }
      }
      p += tsize;
    }
  }
  return null;
}

/* ---- classes.dex ---- */

export function dexScan(b) {
  if (!b || b.length < 0x70 || !(b[0] === 0x64 && b[1] === 0x65 && b[2] === 0x78 && b[3] === 0x0a)) return null;
  const count = u32(b, 0x38), idsOff = u32(b, 0x3c);
  const offsets = [];
  for (let i = 0; i < count; i++) offsets.push(u32(b, idsOff + i * 4));
  const sorted = offsets.slice().sort((a, c) => a - c);
  const next = new Map();
  for (let i = 0; i < sorted.length; i++) next.set(sorted[i], i + 1 < sorted.length ? sorted[i + 1] : b.length);
  return { count, idsOff, offsets, next };
}

function ulebWrite(v) {
  const out = [];
  let x = v >>> 0;
  do { let byte = x & 0x7f; x >>>= 7; if (x) byte |= 0x80; out.push(byte); } while (x);
  return out;
}

function mutf8Bytes(s) {
  const out = [];
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c !== 0 && c < 0x80) out.push(c);
    else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
    else out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
  }
  return out;
}

/* a dex string keeps its slot: the id still points at it, so the new text may
   be shorter or the same length, never longer */
export function dexSetString(bytes, index, text) {
  const scan = dexScan(bytes);
  if (!scan || index < 0 || index >= scan.count) return null;
  const off = scan.offsets[index];
  const end = scan.next.get(off);
  let p = off, n = 0, shift = 0;
  for (;;) { const x = bytes[p++]; n |= (x & 0x7f) << shift; if (!(x & 0x80)) break; shift += 7; if (shift > 35) break; }
  const slot = end - off;
  const body = mutf8Bytes(text);
  const head = ulebWrite(text.length);
  const need = head.length + body.length + 1;
  if (need > slot) return { error: "long", slot, need };
  const out = new Uint8Array(bytes);
  let q = off;
  for (const h of head) out[q++] = h;
  for (const c of body) out[q++] = c;
  out[q++] = 0;
  while (q < end) out[q++] = 0;
  return { bytes: out };
}

/* the dex header carries a checksum and a SHA-1 over the file: both follow */
export function sha1(bytes) {
  const len = bytes.length;
  const total = (((len + 8) >> 6) + 1) << 6;
  const buf = new Uint8Array(total);
  buf.set(bytes);
  buf[len] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(total - 8, Math.floor((len * 8) / 4294967296));
  dv.setUint32(total - 4, (len * 8) >>> 0);
  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
  const w = new Uint32Array(80);
  for (let off = 0; off < total; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
    for (let i = 16; i < 80; i++) {
      const x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
      w[i] = ((x << 1) | (x >>> 31)) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4;
    for (let i = 0; i < 80; i++) {
      let f, k;
      if (i < 20) { f = (b & c) | (~b & d); k = 0x5a827999; }
      else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
      else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
      else { f = b ^ c ^ d; k = 0xca62c1d6; }
      const t = (((a << 5) | (a >>> 27)) + f + e + k + w[i]) >>> 0;
      e = d; d = c; c = ((b << 30) | (b >>> 2)) >>> 0; b = a; a = t;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0; h4 = (h4 + e) >>> 0;
  }
  const out = new Uint8Array(20);
  [h0, h1, h2, h3, h4].forEach((v, i) => put32(out, i * 4, v));
  return out;
}

export function adler32(bytes, start) {
  let a = 1, b = 0;
  const from = start || 0;
  for (let i = from; i < bytes.length; i++) {
    a = (a + bytes[i]) % 65521;
    b = (b + a) % 65521;
  }
  return ((b << 16) | a) >>> 0;
}

/* the SHA-1 sits inside the range the checksum covers, so it goes first */
export function dexFixHeader(bytes) {
  const out = new Uint8Array(bytes);
  out.set(sha1(out.subarray(32)), 12);
  put32(out, 8, adler32(out, 12));
  return out;
}

/* ---- images ---- */

export function pngSize(b) {
  if (!b || b.length < 24) return null;
  if (!(b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47)) return null;
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  return { w: dv.getUint32(16), h: dv.getUint32(20) };
}

export function isIco(b) {
  return !!b && b.length > 6 && b[0] === 0 && b[1] === 0 && (b[2] === 1 || b[2] === 2) && b[3] === 0;
}

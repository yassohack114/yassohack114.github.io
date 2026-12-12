#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
GRIM WiFi Security Suite  v1.0.0
A real Wi-Fi security assessment tool for networks the operator owns or is
explicitly authorised to assess.

Rules this program follows, everywhere:
  * every number it shows comes from a real OS interface or a real capture file;
  * when the OS or the hardware cannot do something, it says so in plain words;
  * no simulated scans, no demo networks, no placeholder findings.

Runs on Windows 10/11 with the Python standard library only (tkinter included).
Authorised use only. No credential capture, no deauthentication, no cracking.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import platform as _platform
import queue
import re
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import traceback
import webbrowser

APP_NAME = "Abu El-Fotouh"
APP_NAME_AR = "أبو الفتوح"
APP_SUB = "WiFi Security Suite"
APP_VERSION = "1.0.0"
APP_BUILD = "2026-12-12"

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_COLORS = {
    "critical": "#ff4d6d",
    "high": "#ff8a4c",
    "medium": "#ffd166",
    "low": "#63b3ff",
    "info": "#93a1b1",
}

# ---------------------------------------------------------------- utilities


def now_iso() -> str:
    return _dt.datetime.now().replace(microsecond=0).isoformat(sep=" ")


def is_windows() -> bool:
    return sys.platform.startswith("win")


def is_linux() -> bool:
    return sys.platform.startswith("linux")


def on_mac() -> bool:
    return sys.platform == "darwin"


_OEM_ENC = None


def _oem_encoding() -> str:
    """Console code page Windows actually used for this process."""
    global _OEM_ENC
    if _OEM_ENC:
        return _OEM_ENC
    enc = "cp437"
    if is_windows():
        try:
            import ctypes

            enc = "cp%d" % int(ctypes.windll.kernel32.GetOEMCP())
            "".encode(enc)
        except Exception:
            enc = "cp437"
    _OEM_ENC = enc
    return enc


def decode_bytes(raw: bytes) -> str:
    """Decode console/command output without mangling Arabic or UTF-8."""
    if not raw:
        return ""
    for enc in ("utf-8", _oem_encoding(), "cp1256", "cp437", "latin-1"):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", "replace")


def run_cmd(args, timeout=25, stdin_text=None):
    """Run a command with NO shell. Returns (rc, stdout, stderr).

    args is always a list, so nothing the user types is ever interpreted by a
    shell. rc 127 means the program is not installed, 124 means it timed out.
    """
    if isinstance(args, str) or not args:
        return 127, "", "internal error: command must be a list"
    try:
        proc = subprocess.run(
            list(args),
            input=(stdin_text.encode("utf-8") if stdin_text else None),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            shell=False,
        )
        return proc.returncode, decode_bytes(proc.stdout), decode_bytes(proc.stderr)
    except FileNotFoundError:
        return 127, "", "not installed: %s" % args[0]
    except PermissionError:
        return 127, "", "not installed or not executable: %s" % args[0]
    except subprocess.TimeoutExpired:
        return 124, "", "timed out after %ss" % timeout
    except Exception as exc:  # noqa: BLE001 - reported to the user, never raised
        return 125, "", "%s: %s" % (type(exc).__name__, exc)


def which(program: str) -> str:
    return shutil.which(program) or ""


def safe_int(value, default=None):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def safe_float(value, default=None):
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return default


RE_MAC = re.compile(r"^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}$")
RE_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def is_mac(text: str) -> bool:
    return bool(RE_MAC.match((text or "").strip()))


def norm_mac(text: str) -> str:
    raw = re.sub(r"[^0-9A-Fa-f]", "", text or "")
    if len(raw) != 12:
        return (text or "").strip().lower()
    return ":".join(raw[i : i + 2] for i in range(0, 12, 2)).lower()


def is_ipv4(text: str) -> bool:
    text = (text or "").strip()
    if not RE_IPV4.match(text):
        return False
    return all(0 <= int(part) <= 255 for part in text.split("."))


def human_bytes(num) -> str:
    try:
        num = float(num)
    except (TypeError, ValueError):
        return "-"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if num < 1024 or unit == "TB":
            return ("%d %s" % (num, unit)) if unit == "B" else ("%.1f %s" % (num, unit))
        num /= 1024.0
    return "%.1f TB" % num


def band_from_channel(channel):
    """Frequency band implied by a channel number, or None when unknown."""
    ch = safe_int(channel)
    if ch is None:
        return None
    if 1 <= ch <= 14:
        return "2.4 GHz"
    if 32 <= ch <= 196:
        return "5 GHz"
    if ch == 6 or 1 <= ch <= 233 and ch >= 200:
        return "6 GHz"
    return None


def band_from_freq(freq):
    """Frequency in MHz -> band name, or None."""
    mhz = safe_int(freq)
    if mhz is None:
        return None
    if 2400 <= mhz <= 2500:
        return "2.4 GHz"
    if 4900 <= mhz <= 5900:
        return "5 GHz"
    if 5925 <= mhz <= 7125:
        return "6 GHz"
    return None


def channel_from_freq(freq):
    mhz = safe_int(freq)
    if mhz is None:
        return None
    if mhz == 2484:
        return 14
    if 2400 <= mhz <= 2500:
        return int((mhz - 2407) / 5)
    if 4900 <= mhz <= 5900:
        return int((mhz - 5000) / 5)
    if 5925 <= mhz <= 7125:
        return int((mhz - 5950) / 5)
    return None


def dbm_to_percent(dbm):
    value = safe_int(dbm)
    if value is None:
        return None
    pct = 2 * (value + 100)
    return max(0, min(100, pct))


def app_data_dir() -> str:
    if is_windows():
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    elif on_mac():
        base = os.path.join(os.path.expanduser("~"), "Library", "Application Support")
    else:
        base = os.environ.get("XDG_DATA_HOME") or os.path.join(
            os.path.expanduser("~"), ".local", "share"
        )
    path = os.path.join(base, "AbuElFotouh")
    try:
        os.makedirs(path, exist_ok=True)
    except OSError:
        path = os.path.join(tempfile.gettempdir(), "AbuElFotouh")
        os.makedirs(path, exist_ok=True)
    return path


# ------------------------------------------------------- Arabic text shaping
# Tk has no BiDi engine and no Arabic shaping on either Windows or X11: a raw
# Arabic string is drawn left to right with isolated letter forms. We therefore
# map letters to their presentation forms and reorder the string into visual
# order before it reaches a widget. Set the setting "arabic_shape" to "off" to
# display raw logical strings instead (some Tk builds do shape natively).

# char: (isolated, final, initial, medial)  None = form does not exist
_AR_FORMS = {
    "\u0621": ("\ufe80", None, None, None),
    "\u0622": ("\ufe81", "\ufe82", None, None),
    "\u0623": ("\ufe83", "\ufe84", None, None),
    "\u0624": ("\ufe85", "\ufe86", None, None),
    "\u0625": ("\ufe87", "\ufe88", None, None),
    "\u0626": ("\ufe89", "\ufe8a", "\ufe8b", "\ufe8c"),
    "\u0627": ("\ufe8d", "\ufe8e", None, None),
    "\u0628": ("\ufe8f", "\ufe90", "\ufe91", "\ufe92"),
    "\u0629": ("\ufe93", "\ufe94", None, None),
    "\u062a": ("\ufe95", "\ufe96", "\ufe97", "\ufe98"),
    "\u062b": ("\ufe99", "\ufe9a", "\ufe9b", "\ufe9c"),
    "\u062c": ("\ufe9d", "\ufe9e", "\ufe9f", "\ufea0"),
    "\u062d": ("\ufea1", "\ufea2", "\ufea3", "\ufea4"),
    "\u062e": ("\ufea5", "\ufea6", "\ufea7", "\ufea8"),
    "\u062f": ("\ufea9", "\ufeaa", None, None),
    "\u0630": ("\ufeab", "\ufeac", None, None),
    "\u0631": ("\ufead", "\ufeae", None, None),
    "\u0632": ("\ufeaf", "\ufeb0", None, None),
    "\u0633": ("\ufeb1", "\ufeb2", "\ufeb3", "\ufeb4"),
    "\u0634": ("\ufeb5", "\ufeb6", "\ufeb7", "\ufeb8"),
    "\u0635": ("\ufeb9", "\ufeba", "\ufebb", "\ufebc"),
    "\u0636": ("\ufebd", "\ufebe", "\ufebf", "\ufec0"),
    "\u0637": ("\ufec1", "\ufec2", "\ufec3", "\ufec4"),
    "\u0638": ("\ufec5", "\ufec6", "\ufec7", "\ufec8"),
    "\u0639": ("\ufec9", "\ufeca", "\ufecb", "\ufecc"),
    "\u063a": ("\ufecd", "\ufece", "\ufecf", "\ufed0"),
    "\u0641": ("\ufed1", "\ufed2", "\ufed3", "\ufed4"),
    "\u0642": ("\ufed5", "\ufed6", "\ufed7", "\ufed8"),
    "\u0643": ("\ufed9", "\ufeda", "\ufedb", "\ufedc"),
    "\u0644": ("\ufedd", "\ufede", "\ufedf", "\ufee0"),
    "\u0645": ("\ufee1", "\ufee2", "\ufee3", "\ufee4"),
    "\u0646": ("\ufee5", "\ufee6", "\ufee7", "\ufee8"),
    "\u0647": ("\ufee9", "\ufeea", "\ufeeb", "\ufeec"),
    "\u0648": ("\ufeed", "\ufeee", None, None),
    "\u0649": ("\ufeef", "\ufef0", None, None),
    "\u064a": ("\ufef1", "\ufef2", "\ufef3", "\ufef4"),
    "\u067e": ("\ufb56", "\ufb57", "\ufb58", "\ufb59"),
    "\u0686": ("\ufb7a", "\ufb7b", "\ufb7c", "\ufb7d"),
    "\u0698": ("\ufb8a", "\ufb8b", None, None),
    "\u06a9": ("\ufb8e", "\ufb8f", "\ufb90", "\ufb91"),
    "\u06af": ("\ufb92", "\ufb93", "\ufb94", "\ufb95"),
    "\u06cc": ("\ufbfc", "\ufbfd", "\ufbfe", "\ufbff"),
}

_AR_LAM_ALEF = {
    "\u0622": ("\ufef5", "\ufef6"),
    "\u0623": ("\ufef7", "\ufef8"),
    "\u0625": ("\ufef9", "\ufefa"),
    "\u0627": ("\ufefb", "\ufefc"),
}

_AR_MARKS = set(
    "\u0610\u0611\u0612\u0613\u0614\u0615\u0616\u0617\u0618\u0619\u061a"
    "\u064b\u064c\u064d\u064e\u064f\u0650\u0651\u0652\u0653\u0654\u0655"
    "\u0656\u0657\u0658\u0659\u065a\u065b\u065c\u065d\u065e\u065f\u0670"
    "\u06d6\u06d7\u06d8\u06d9\u06da\u06db\u06dc\u06df\u06e0\u06e1\u06e2"
    "\u06e3\u06e4\u06e7\u06e8\u06ea\u06eb\u06ec\u06ed"
)
_TATWEEL = "\u0640"
_LTR_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/\\%@#+=\-\[\]()<>|~^$&*!?]*")


def _joins_forward(ch: str) -> bool:
    forms = _AR_FORMS.get(ch)
    return bool(forms and forms[2])


def _joins_backward(ch: str) -> bool:
    forms = _AR_FORMS.get(ch)
    return bool(forms and forms[1])


def shape_arabic(text: str) -> str:
    """Map Arabic letters to presentation forms using joining context."""
    if not text:
        return text
    chars = list(text)
    out = []
    i = 0
    total = len(chars)
    while i < total:
        ch = chars[i]
        if ch in _AR_FORMS:
            # look backwards past marks and tatweel for a joining neighbour
            j = len(out) - 1
            prev = None
            while j >= 0:
                cand = out[j]
                if cand in _AR_MARKS or cand == _TATWEEL:
                    j -= 1
                    continue
                prev = cand
                break
            prev_joins = bool(prev and _joins_forward(prev))
            # look forwards past marks for the next real letter
            k = i + 1
            while k < total and (chars[k] in _AR_MARKS or chars[k] == _TATWEEL):
                k += 1
            nxt = chars[k] if k < total else ""
            next_joins = bool(nxt and _joins_backward(nxt))
            # lam + alef ligature
            if ch == "\u0644" and nxt in _AR_LAM_ALEF:
                iso, fin = _AR_LAM_ALEF[nxt]
                out.append(fin if prev_joins else iso)
                for m in chars[i + 1 : k]:
                    out.append(m)
                i = k + 1
                continue
            forms = _AR_FORMS[ch]
            if prev_joins and next_joins and forms[3]:
                out.append(forms[3])
            elif prev_joins and forms[1]:
                out.append(forms[1])
            elif next_joins and forms[2]:
                out.append(forms[2])
            else:
                out.append(forms[0])
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _has_arabic(text: str) -> bool:
    for ch in text:
        if "\u0600" <= ch <= "\u06ff" or "\ufb50" <= ch <= "\ufeff":
            return True
    return False


def to_visual(text: str) -> str:
    """Reorder a shaped mixed string into the visual order Tk will draw."""
    if not text:
        return text
    reversed_text = text[::-1]
    # re-reverse every Latin/digit token so numbers, IPs and MACs stay readable
    return _LTR_TOKEN.sub(lambda m: m.group(0)[::-1], reversed_text)


def rtl(text: str) -> str:
    """Prepare a user-visible string for display in Tk (line by line)."""
    if not text or not _has_arabic(text):
        return text
    if not ARABIC_SHAPING:
        return text
    return "\n".join(to_visual(shape_arabic(line)) for line in str(text).split("\n"))


ARABIC_SHAPING = True


# ------------------------------------------------------------------- i18n
TEXTS = {
    "ar": {
        "app.tagline": "منصة تقييم أمن الشبكات اللاسلكية",
        "nav.dash": "لوحة التحكم",
        "nav.adapter": "الأدابتور",
        "nav.discovery": "اكتشاف الشبكات",
        "nav.assessment": "التقييم الأمني",
        "nav.localnet": "الشبكة المحلية",
        "nav.pcap": "تحليل الحزم",
        "nav.monitor": "المراقبة الحية",
        "nav.history": "السجل",
        "nav.report": "التقارير",
        "nav.settings": "الإعدادات",
        "nav.about": "عن البرنامج",
        "btn.scan": "مسح الشبكات",
        "btn.refresh": "تحديث",
        "btn.switch_lang": "بدّل اللغة",
        "btn.browse": "اختيار ملف",
        "btn.analyse": "تحليل",
        "btn.export": "تصدير تقرير HTML",
        "btn.open_report": "فتح التقرير",
        "btn.start": "تشغيل المراقبة",
        "btn.stop": "إيقاف المراقبة",
        "btn.load_netsh": "تحميل مسح محفوظ",
        "btn.copy": "نسخ",
        "btn.close": "إغلاق",
        "btn.accept": "فهمت، أبدأ",
        "lbl.status": "الحالة",
        "lbl.ready": "جاهز",
        "lbl.none": "لا يوجد",
        "lbl.unknown": "غير معروف",
        "lbl.yes": "نعم",
        "lbl.no": "لا",
        "lbl.source": "المصدر",
        "lbl.live": "مسح مباشر",
        "lbl.offline": "ملف محفوظ",
        "lbl.not_supported": "غير مدعوم",
        "lbl.failed": "فشل",
        "lbl.severity": "الخطورة",
        "lbl.evidence": "الدليل",
        "lbl.explanation": "الشرح",
        "lbl.fix": "الحل",
        "lbl.ssid": "اسم الشبكة",
        "lbl.bssid": "عنوان الراوتر",
        "lbl.signal": "الإشارة",
        "lbl.channel": "القناة",
        "lbl.band": "التردد",
        "lbl.auth": "المصادقة",
        "lbl.enc": "التشفير",
        "lbl.radio": "نوع الراديو",
        "lbl.hidden": "مخفية",
        "lbl.count": "العدد",
        "lbl.time": "الوقت",
        "lbl.detail": "التفاصيل",
        "lbl.type": "النوع",
        "lbl.value": "القيمة",
        "lbl.filter": "فلتر",
        "lbl.target": "الشبكة",
        "lbl.findings": "الملاحظات",
        "lbl.networks": "الشبكات",
        "lbl.adapter": "الأدابتور",
        "lbl.driver": "التعريف",
        "lbl.vendor": "المصنّع",
        "lbl.state": "الحالة",
        "lbl.bands": "الترددات المدعومة",
        "lbl.standards": "المعايير المدعومة",
        "lbl.monitor_mode": "وضع المراقبة (Monitor Mode)",
        "lbl.mac": "عنوان الجهاز",
        "lbl.interval": "الفاصل الزمني (ثانية)",
        "lbl.gateway": "البوابة",
        "lbl.dns": "خوادم DNS",
        "lbl.dhcp": "DHCP",
        "lbl.lease": "مدة الإيجار",
        "lbl.ip": "العنوان",
        "lbl.devices": "الأجهزة",
        "lbl.protocols": "البروتوكولات",
        "lbl.talkers": "أكتر الأجهزة حركة",
        "lbl.dns_q": "استعلامات DNS",
        "lbl.dhcp_ev": "أحداث DHCP",
        "lbl.packets": "الحزم",
        "lbl.bytes": "الحجم",
        "lbl.duration": "المدة",
        "lbl.format": "الصيغة",
        "lbl.linktype": "نوع الرابط",
        "lbl.file": "الملف",
        "lbl.events": "الأحداث",
        "lbl.scans": "المسحات",
        "lbl.db": "قاعدة البيانات",
        "lbl.language": "اللغة",
        "lbl.arabic_shape": "تشكيل الحروف العربية",
        "lbl.sample": "معاينة",
        "lbl.version": "الإصدار",
        "lbl.platform": "النظام",
        "lbl.tshark": "tshark",
        "lbl.notes": "ملاحظات",
        "sev.critical": "حرجة",
        "sev.high": "عالية",
        "sev.medium": "متوسطة",
        "sev.low": "منخفضة",
        "sev.info": "معلومة",
        "msg.scanning": "بجيب الشبكات من الويندوز...",
        "msg.scan_done": "المسح خلص: {n} شبكة، {f} ملاحظة.",
        "msg.scan_failed": "المسح فشل: {e}",
        "msg.no_adapter": "مفيش أدابتور واي فاي شغال على الجهاز ده.",
        "msg.no_wireless_linux": "مفيش واجهة لاسلكية على النظام ده. البرنامج بيقول الحقيقة بدل ما يخترع شبكات.",
        "msg.unsupported_platform": "المنصة دي مش مدعومة للمسح المباشر. تقدر تحلل ملف مسح محفوظ من قسم الاكتشاف.",
        "msg.monitor_win": "وضع المراقبة مش موجود على ويندوز. ويندوز بيدي قائمة الشبكات من الـdriver بس، ومفيش حقن أو التقاط إطارات خام. ده محتاج لينكس وأدابتور بيدعم monitor mode.",
        "msg.monitor_linux": "على لينكس: {r}",
        "msg.permission_title": "قبل ما تبدأ",
        "msg.permission_body": "البرنامج ده بيقرأ إعدادات الشبكة من جهازك عشان يقيّم أمانها. استخدمه على شبكة إنت مالكها أو معاك إذن مكتوب بتقييمها. البرنامج مش بيجمع باسوردات ومش بيفصل أجهزة عن الشبكة.",
        "msg.no_data": "لسه مفيش بيانات. اضغط \"مسح الشبكات\" أو حمّل ملف مسح محفوظ.",
        "msg.offline_banner": "المعروض دلوقتي من ملف محفوظ، مش مسح مباشر: {f}",
        "msg.monitor_running": "المراقبة شغالة كل {s} ثانية.",
        "msg.monitor_stopped": "المراقبة اتوقفت.",
        "msg.report_saved": "التقرير اتحفظ: {p}",
        "msg.report_failed": "التقرير فشل: {e}",
        "msg.pcap_failed": "تحليل الملف فشل: {e}",
        "msg.pcap_ok": "التحليل خلص: {n} حزمة.",
        "msg.file_missing": "الملف مش موجود.",
        "msg.db_ok": "قاعدة البيانات: {p}",
        "msg.need_scan": "اعمل مسح الأول عشان التقييم يشتغل على بيانات حقيقية.",
        "msg.loaded": "تم تحميل {f}: {n} شبكة.",
        "msg.load_failed": "تحميل الملف فشل: {e}",
        "msg.tshark_found": "tshark موجود ({p})، بس التحليل بيستخدم القارئ الداخلي عشان يشتغل على أي جهاز.",
        "msg.tshark_missing": "tshark مش مثبّت، فالتحليل شغال بالقارئ الداخلي (pcap و pcapng).",
        "msg.no_findings": "مفيش ملاحظات على البيانات المرصودة. ده مش معناه إن الشبكة آمنة 100%، معناه إن اللي في الإطارات مبينش مشكلة.",
        "msg.dup_bssid": "نفس عنوان الراوتر ظهر أكتر من مرة في المسح.",
        "msg.channel_chart": "توزيع القنوات",
        "msg.topology": "خريطة الشبكة المحلية",
        "msg.select_finding": "اختار ملاحظة من الجدول تشوف دليلها وحلها.",
        "msg.select_scan": "اختار مسح من القائمة.",
        "msg.monitor_events": "مفيش أحداث لسه.",
        "msg.pcap_hint": "اختار ملف .pcap أو .pcapng إنت مسجله بنفسك، والبرنامج هيقراه ويطلع الأرقام الحقيقية منه.",
        "msg.saved": "اتحفظ.",
        "msg.export_first": "اعمل مسح أو حمّل ملف الأول.",
        "msg.perm_required": "لازم توافق على شرط الاستخدام قبل المسح.",
        "f.open.title": "شبكة مفتوحة بدون تشفير",
        "f.open.why": "الشبكة بتعلن إنها مفتوحة (Authentication: Open و Encryption: None). أي جهاز حواليك يقدر يقرا الترافيك ويبقى جزء من الشبكة من غير أي مفتاح.",
        "f.open.fix": "فعّل WPA2-PSK أو WPA3-Personal بكلمة سر طويلة على الراوتر، واقفل الشبكة المفتوحة.",
        "f.wep.title": "تشفير WEP قديم ومكسور",
        "f.wep.why": "WEP اتكسر من سنين، وأي حد حواليك يقدر يطلع المفتاح من كام حزمة. وجوده معناه إن الشبكة محمية بشكل شكلي بس.",
        "f.wep.fix": "غيّر التشفير لـ WPA2-PSK (AES/CCMP) أو WPA3. لو الراوتر مش بيدعم غير WEP، استبدله.",
        "f.tkip.title": "TKIP مستخدم مع WPA",
        "f.tkip.why": "TKIP تصميم قديم فيه ثغرات معروفة، وخلط TKIP مع WPA2 بيخفّض مستوى الشبكة كلها لأضعف خيار فيها.",
        "f.tkip.fix": "خلي التشفير CCMP/AES بس، وشيل TKIP من إعدادات الراوتر.",
        "f.wpa1.title": "WPA من الجيل الأول",
        "f.wpa1.why": "WPA-PSK بالمفتاح الثابت أقدم من WPA2 وبيقبل هجمات أسرع على الـhandshake.",
        "f.wpa1.fix": "حوّل لـ WPA2-PSK (AES) أو WPA3-Personal.",
        "f.enterprise.title": "شبكة WPA2/WPA3-Enterprise",
        "f.enterprise.why": "المصادقة هنا على سيرفر RADIUS، وأمانها بيعتمد على إعداد السيرفر والشهادات. من الإطارات لوحدها مش ممكن نتأكد إن الشهادات متظبطة ولا لأ.",
        "f.enterprise.fix": "راجع إعداد الـRADIUS: شهادات سيرفر موقعة، تحقق من شهادة العميل، وEAP-TLS بدل ما يكون فيه خيارات أضعف.",
        "f.wpa3ok.title": "WPA3-Personal",
        "f.wpa3ok.why": "WPA3-Personal بيستخدم SAE اللي بيمنع هجوم الـoffline guessing على الـhandshake. ده أقوى خيار متاح للبيوت دلوقتي.",
        "f.wpa3ok.fix": "مفيش حاجة مطلوبة. سيب الإعداد زي ما هو.",
        "f.wpa3trans.title": "وضع الانتقال WPA2/WPA3",
        "f.wpa3trans.why": "الراوتر بيقبل WPA2 وWPA3 مع بعض عشان الأجهزة القديمة. ده بيخلي أي جهاز يستخدم WPA2 ويرجع الشبكة لمستوى أضعف.",
        "f.wpa3trans.fix": "لما كل أجهزتك تدعم WPA3، اقفل WPA2 من إعدادات الراوتر وسيب WPA3 بس.",
        "f.owe.title": "شبكة OWE (Wi-Fi Enhanced Open)",
        "f.owe.why": "OWE بتشفير الترافيك من غير باسورد. أحسن من شبكة مفتوحة عادية، بس مفيش تحكم مين يدخل الشبكة.",
        "f.owe.fix": "لو الشبكة دي خاصة، استخدم WPA2/WPA3 بكلمة سر بدل OWE.",
        "f.hidden.title": "اسم الشبكة مخفي",
        "f.hidden.why": "إخفاء الاسم مش حماية: الاسم بيظهر في إطارات الأجهزة المتصلة، وأي أداة مسح بتلاقيه. الفايدة الوحيدة إنه بيقلل الفضول العابر.",
        "f.hidden.fix": "متعتمدش على إخفاء الاسم كإجراء أمني. الأمان الحقيقي هو WPA3 أو WPA2 بمفتاح قوي.",
        "f.ssid_split.title": "نفس الاسم بإعدادات أمان مختلفة",
        "f.ssid_split.why": "فيه أكتر من راوتر بيعلنوا نفس اسم الشبكة بمستوى تشفير مختلف. ده بيحصل في شبكات mesh، وكمان بيحصل في هجوم evil twin اللي بيخليك تتصل براوتر مزوّر بنفس الاسم.",
        "f.ssid_split.fix": "اتأكد إن كل الأجهزة اللي بتعلن الاسم ده بتاعتك. لو فيه واحد غريب، غيّر اسم شبكتك وكلمة سرها.",
        "f.bssid_conflict.title": "نفس عنوان الراوتر بأسماء مختلفة",
        "f.bssid_conflict.why": "عنوان MAC واحد بيعلن أسماء شبكات مختلفة. ده مش طبيعي في راوتر واحد، وغالبًا معناه إعداد غلط أو انتحال.",
        "f.bssid_conflict.fix": "راجع إعدادات الراوتر صاحب العنوان ده. لو مش بتاعك، بلّغ عنه.",
        "f.dup_bssid.title": "تكرار في نتائج المسح",
        "f.dup_bssid.why": "نفس الـBSSID ظهر أكتر من مرة في نفس المسح. ده ممكن يكون طبيعي في شبكة فيها أكتر من راديو، بس بنعرضه عشان تعرف.",
        "f.dup_bssid.fix": "اتأكد من عدد الـSSID الظاهرة على الراوتر. لو مش متوقع، راجع إعدادات الواي فاي.",
        "f.noinfo.title": "بيانات التشفير ناقصة",
        "f.noinfo.why": "الويندوز مرجّعش نوع التشفير للشبكة دي، فمش ممكن نحكم عليها من غير دليل.",
        "f.noinfo.fix": "قرّب من الراوتر واعمل مسح تاني عشان البيانات تكتمل.",
    },
    "en": {
        "app.tagline": "Wireless Network Security Assessment Platform",
        "nav.dash": "Dashboard",
        "nav.adapter": "Adapter",
        "nav.discovery": "Discovery",
        "nav.assessment": "Assessment",
        "nav.localnet": "Local network",
        "nav.pcap": "Packet analysis",
        "nav.monitor": "Live monitoring",
        "nav.history": "History",
        "nav.report": "Reports",
        "nav.settings": "Settings",
        "nav.about": "About",
        "btn.scan": "Scan networks",
        "btn.refresh": "Refresh",
        "btn.switch_lang": "Switch language",
        "btn.browse": "Browse",
        "btn.analyse": "Analyse",
        "btn.export": "Export HTML report",
        "btn.open_report": "Open report",
        "btn.start": "Start monitoring",
        "btn.stop": "Stop monitoring",
        "btn.load_netsh": "Load saved scan",
        "btn.copy": "Copy",
        "btn.close": "Close",
        "btn.accept": "Understood, start",
        "lbl.status": "Status",
        "lbl.ready": "Ready",
        "lbl.none": "None",
        "lbl.unknown": "Unknown",
        "lbl.yes": "Yes",
        "lbl.no": "No",
        "lbl.source": "Source",
        "lbl.live": "Live scan",
        "lbl.offline": "Saved file",
        "lbl.not_supported": "Not supported",
        "lbl.failed": "Failed",
        "lbl.severity": "Severity",
        "lbl.evidence": "Evidence",
        "lbl.explanation": "Explanation",
        "lbl.fix": "Fix",
        "lbl.ssid": "SSID",
        "lbl.bssid": "BSSID",
        "lbl.signal": "Signal",
        "lbl.channel": "Channel",
        "lbl.band": "Band",
        "lbl.auth": "Authentication",
        "lbl.enc": "Encryption",
        "lbl.radio": "Radio type",
        "lbl.hidden": "Hidden",
        "lbl.count": "Count",
        "lbl.time": "Time",
        "lbl.detail": "Detail",
        "lbl.type": "Type",
        "lbl.value": "Value",
        "lbl.filter": "Filter",
        "lbl.target": "Target",
        "lbl.findings": "Findings",
        "lbl.networks": "Networks",
        "lbl.adapter": "Adapter",
        "lbl.driver": "Driver",
        "lbl.vendor": "Vendor",
        "lbl.state": "State",
        "lbl.bands": "Supported bands",
        "lbl.standards": "Supported standards",
        "lbl.monitor_mode": "Monitor mode",
        "lbl.mac": "MAC address",
        "lbl.interval": "Interval (seconds)",
        "lbl.gateway": "Gateway",
        "lbl.dns": "DNS servers",
        "lbl.dhcp": "DHCP",
        "lbl.lease": "Lease",
        "lbl.ip": "Address",
        "lbl.devices": "Devices",
        "lbl.protocols": "Protocols",
        "lbl.talkers": "Top talkers",
        "lbl.dns_q": "DNS queries",
        "lbl.dhcp_ev": "DHCP events",
        "lbl.packets": "Packets",
        "lbl.bytes": "Bytes",
        "lbl.duration": "Duration",
        "lbl.format": "Format",
        "lbl.linktype": "Link type",
        "lbl.file": "File",
        "lbl.events": "Events",
        "lbl.scans": "Scans",
        "lbl.db": "Database",
        "lbl.language": "Language",
        "lbl.arabic_shape": "Arabic letter shaping",
        "lbl.sample": "Preview",
        "lbl.version": "Version",
        "lbl.platform": "Platform",
        "lbl.tshark": "tshark",
        "lbl.notes": "Notes",
        "sev.critical": "Critical",
        "sev.high": "High",
        "sev.medium": "Medium",
        "sev.low": "Low",
        "sev.info": "Info",
        "msg.scanning": "Reading the network list from Windows...",
        "msg.scan_done": "Scan finished: {n} networks, {f} findings.",
        "msg.scan_failed": "Scan failed: {e}",
        "msg.no_adapter": "No working Wi-Fi adapter was found on this machine.",
        "msg.no_wireless_linux": "No wireless interface on this system. The app reports that instead of inventing networks.",
        "msg.unsupported_platform": "This platform has no supported live scan. You can analyse a saved scan file from the Discovery section.",
        "msg.monitor_win": "Monitor mode does not exist on Windows. Windows exposes the driver's network list only: no raw frame capture, no injection. That needs Linux and an adapter with monitor mode.",
        "msg.monitor_linux": "On Linux: {r}",
        "msg.permission_title": "Before you start",
        "msg.permission_body": "This program reads your machine's network configuration to assess it. Use it on a network you own or have written permission to assess. It does not capture passwords and does not disconnect devices.",
        "msg.no_data": "No data yet. Press \"Scan networks\" or load a saved scan.",
        "msg.offline_banner": "Showing a saved file, not a live scan: {f}",
        "msg.monitor_running": "Monitoring every {s} seconds.",
        "msg.monitor_stopped": "Monitoring stopped.",
        "msg.report_saved": "Report saved: {p}",
        "msg.report_failed": "Report failed: {e}",
        "msg.pcap_failed": "File analysis failed: {e}",
        "msg.pcap_ok": "Analysis finished: {n} packets.",
        "msg.file_missing": "That file does not exist.",
        "msg.db_ok": "Database: {p}",
        "msg.need_scan": "Run a scan first so the assessment works on real data.",
        "msg.loaded": "Loaded {f}: {n} networks.",
        "msg.load_failed": "Could not load the file: {e}",
        "msg.tshark_found": "tshark is present ({p}), but analysis uses the built-in reader so it works on any machine.",
        "msg.tshark_missing": "tshark is not installed, so analysis uses the built-in reader (pcap and pcapng).",
        "msg.no_findings": "No findings on the observed data. That does not prove the network is secure; it means nothing in the beacon data showed a problem.",
        "msg.dup_bssid": "The same BSSID appeared more than once in this scan.",
        "msg.channel_chart": "Channel distribution",
        "msg.topology": "Local network map",
        "msg.select_finding": "Select a finding to see its evidence and fix.",
        "msg.select_scan": "Select a scan from the list.",
        "msg.monitor_events": "No events yet.",
        "msg.pcap_hint": "Pick a .pcap or .pcapng file you captured yourself; the app reads it and reports the real numbers.",
        "msg.saved": "Saved.",
        "msg.export_first": "Scan or load a file first.",
        "msg.perm_required": "You must accept the usage notice before scanning.",
        "f.open.title": "Open network with no encryption",
        "f.open.why": "The network advertises Authentication: Open and Encryption: None. Any device nearby can read its traffic and join it with no key at all.",
        "f.open.fix": "Turn on WPA2-PSK or WPA3-Personal with a long passphrase, and disable the open network.",
        "f.wep.title": "WEP, broken encryption",
        "f.wep.why": "WEP has been broken for years; the key can be recovered from a few thousand frames. Its presence means the network is protected only in appearance.",
        "f.wep.fix": "Switch to WPA2-PSK (AES/CCMP) or WPA3. If the router cannot do better than WEP, replace it.",
        "f.tkip.title": "TKIP used with WPA",
        "f.tkip.why": "TKIP is an old design with known weaknesses, and mixing it with WPA2 drags the whole network down to its weakest option.",
        "f.tkip.fix": "Use CCMP/AES only and remove TKIP from the router settings.",
        "f.wpa1.title": "First-generation WPA",
        "f.wpa1.why": "WPA-PSK with a static key is older than WPA2 and allows faster attacks against the handshake.",
        "f.wpa1.fix": "Move to WPA2-PSK (AES) or WPA3-Personal.",
        "f.enterprise.title": "WPA2/WPA3-Enterprise network",
        "f.enterprise.why": "Authentication goes to a RADIUS server, so its security depends on the server configuration and certificates. Beacon data alone cannot show whether those are set up correctly.",
        "f.enterprise.fix": "Review the RADIUS setup: signed server certificates, client certificate validation, and EAP-TLS instead of weaker methods.",
        "f.wpa3ok.title": "WPA3-Personal",
        "f.wpa3ok.why": "WPA3-Personal uses SAE, which blocks offline guessing against a captured handshake. It is the strongest option available for homes today.",
        "f.wpa3ok.fix": "Nothing required. Leave the setting as it is.",
        "f.wpa3trans.title": "WPA2/WPA3 transition mode",
        "f.wpa3trans.why": "The router accepts both WPA2 and WPA3 for older devices. Any device that uses WPA2 pulls the network back to the weaker level.",
        "f.wpa3trans.fix": "Once all your devices support WPA3, disable WPA2 and keep WPA3 only.",
        "f.owe.title": "OWE network (Wi-Fi Enhanced Open)",
        "f.owe.why": "OWE encrypts traffic without a password. Better than a plain open network, but it does not control who joins.",
        "f.owe.fix": "If this network is private, use WPA2/WPA3 with a passphrase instead of OWE.",
        "f.hidden.title": "Hidden SSID",
        "f.hidden.why": "Hiding the name is not protection: it appears in frames from connected devices and any scanner finds it. The only gain is less casual attention.",
        "f.hidden.fix": "Do not rely on a hidden name as a security control. Real protection is WPA3 or WPA2 with a strong key.",
        "f.ssid_split.title": "Same SSID, different security settings",
        "f.ssid_split.why": "More than one access point advertises the same network name with a different encryption level. That happens in mesh networks, and it also happens in an evil twin attack that puts a lookalike access point next to yours.",
        "f.ssid_split.fix": "Confirm every access point advertising that name is yours. If one is not, change your network name and passphrase.",
        "f.bssid_conflict.title": "Same BSSID advertising different SSIDs",
        "f.bssid_conflict.why": "One MAC address advertises several network names. That is not normal for a single access point and usually means a misconfiguration or spoofing.",
        "f.bssid_conflict.fix": "Check the settings of the router that owns that address. If it is not yours, report it.",
        "f.dup_bssid.title": "Duplicate entry in the scan",
        "f.dup_bssid.why": "The same BSSID appeared more than once in one scan. That can be normal on a multi-radio access point, so it is listed for information.",
        "f.dup_bssid.fix": "Check how many SSIDs the router advertises. If that is unexpected, review its Wi-Fi settings.",
        "f.noinfo.title": "Encryption data missing",
        "f.noinfo.why": "Windows did not report the encryption type for this network, so it cannot be judged without evidence.",
        "f.noinfo.fix": "Move closer to the access point and scan again so the data is complete.",
    },
}


def T(key: str, **fmt) -> str:
    """Look up a UI string in the active language."""
    lang = globals().get("LANG", "ar")
    table = TEXTS.get(lang) or TEXTS["ar"]
    text = table.get(key)
    if text is None:
        text = TEXTS["ar"].get(key, key)
    if fmt:
        try:
            text = text.format(**fmt)
        except (KeyError, IndexError):
            pass
    return text


def sev_label(sev: str) -> str:
    return T("sev." + sev)


LANG = "ar"


# --------------------------------------------------------------- data model
from dataclasses import dataclass, field as _field


@dataclass
class Network:
    ssid: str = ""
    bssid: str = ""
    auth: str = ""
    encryption: str = ""
    signal: int = None
    signal_dbm: int = None
    freq: int = None
    signal_source: str = ""
    channel: int = None
    band: str = ""
    band_source: str = ""
    radio: str = ""
    network_type: str = ""
    raw: dict = _field(default_factory=dict)

    @property
    def hidden(self):
        return not self.ssid.strip()

    @property
    def signal_text(self):
        if self.signal_dbm is not None:
            return "%d dBm" % self.signal_dbm
        if self.signal is not None:
            return "%d%%" % self.signal
        return "-"

    @property
    def display_ssid(self):
        return self.ssid if self.ssid.strip() else "<hidden>"

    def evidence(self):
        out = ["SSID: %s" % (self.ssid if self.ssid.strip() else "(empty in beacon)")]
        if self.bssid:
            out.append("BSSID: %s" % self.bssid)
        if self.auth:
            out.append("Authentication: %s" % self.auth)
        if self.encryption:
            out.append("Encryption: %s" % self.encryption)
        if self.radio:
            out.append("Radio type: %s" % self.radio)
        if self.channel is not None:
            out.append("Channel: %s" % self.channel)
        if self.signal_dbm is not None:
            out.append("Signal: %d dBm" % self.signal_dbm)
        elif self.signal is not None:
            out.append("Signal: %d%%" % self.signal)
        if self.freq:
            out.append("Frequency: %s MHz" % self.freq)
        return out


@dataclass
class ScanResult:
    source: str = "live"
    source_label: str = ""
    adapter: str = ""
    networks: list = _field(default_factory=list)
    raw_text: str = ""
    error: str = ""
    ts: str = ""
    notes: list = _field(default_factory=list)

    def __post_init__(self):
        if not self.ts:
            self.ts = now_iso()

    @property
    def ok(self):
        return not self.error


@dataclass
class Adapter:
    name: str = ""
    description: str = ""
    state: str = ""
    ssid: str = ""
    bssid: str = ""
    radio: str = ""
    signal: str = ""
    channel: str = ""
    mac: str = ""
    driver: str = ""
    driver_version: str = ""
    driver_date: str = ""
    vendor: str = ""
    standards: list = _field(default_factory=list)
    bands: list = _field(default_factory=list)
    bands_source: str = ""
    hosted_network: str = ""
    monitor: str = ""
    notes: list = _field(default_factory=list)


@dataclass
class Finding:
    rule_id: str = ""
    severity: str = "info"
    ssid: str = ""
    bssid: str = ""
    evidence: list = _field(default_factory=list)

    @property
    def title(self):
        return T("f.%s.title" % self.rule_id)

    @property
    def why(self):
        return T("f.%s.why" % self.rule_id)

    @property
    def fix(self):
        return T("f.%s.fix" % self.rule_id)


@dataclass
class IfaceInfo:
    name: str = ""
    description: str = ""
    mac: str = ""
    ipv4: list = _field(default_factory=list)
    gateway: list = _field(default_factory=list)
    dns: list = _field(default_factory=list)
    dhcp_enabled: str = ""
    dhcp_server: str = ""
    lease_obtained: str = ""
    lease_expires: str = ""
    media_state: str = ""
    wireless: bool = False
    unknown_labels: list = _field(default_factory=list)


@dataclass
class ArpEntry:
    ip: str = ""
    mac: str = ""
    kind: str = ""
    iface_ip: str = ""
    system: bool = False


@dataclass
class LocalNetResult:
    interfaces: list = _field(default_factory=list)
    arp: list = _field(default_factory=list)
    error: str = ""
    ts: str = ""
    source: str = "live"

    def __post_init__(self):
        if not self.ts:
            self.ts = now_iso()

    def primary(self):
        for iface in self.interfaces:
            if iface.gateway:
                return iface
        for iface in self.interfaces:
            if iface.ipv4:
                return iface
        return self.interfaces[0] if self.interfaces else None


# ------------------------------------------------------------ text parsers
def split_field(line):
    """Split a 'Label ....... : value' line. Returns (label, value)."""
    if ":" not in line:
        return None, line.strip()
    left, right = line.split(":", 1)
    label = left.strip().strip(".").strip()
    if not label:
        return None, line.strip()
    return label, right.strip()


def looks_like_ip(value):
    value = (value or "").strip()
    if is_ipv4(value):
        return True
    return bool(re.match(r"^[0-9A-Fa-f:]{3,}(%\d+)?$", value)) and value.count(":") >= 2


RE_SSID_HDR = re.compile(r"^SSID\s+(\d+)\s*:\s*(.*)$", re.I)
RE_BSSID_HDR = re.compile(r"^BSSID\s+(\d+)\s*:\s*(.*)$", re.I)
ENC_VALUES = {
    "ccmp": "CCMP",
    "tkip": "TKIP",
    "gcmp": "GCMP",
    "wep": "WEP",
    "none": "None",
    "open": "None",
}
AUTH_HINTS = ("wpa", "owe", "open", "shared", "802.1x", "مفتوح", "مشترك", "wep")


class DiscoveryEngine:
    """Reads the Wi-Fi network list from the OS, or from a saved netsh dump."""

    def scan_live(self):
        if is_windows():
            rc, out, err = run_cmd(["netsh", "wlan", "show", "networks", "mode=bssid"], 45)
            if rc != 0 and not out.strip():
                return ScanResult(
                    source="live",
                    source_label=T("lbl.live"),
                    error=(err or "netsh returned no output").strip(),
                )
            result = self.parse(out, source="live", label=T("lbl.live"))
            if err.strip():
                result.notes.append(err.strip())
            return result
        if is_linux():
            return self.scan_linux()
        return ScanResult(
            source="live", source_label=T("lbl.live"), error=T("msg.unsupported_platform")
        )

    def scan_linux(self):
        """nmcli first (fast, no root), then a direct iw scan (dBm and RSN detail)."""
        iface = linux_wireless_iface()
        if not iface:
            return ScanResult(source="live", source_label=T("lbl.live"),
                              error=T("msg.no_wireless_linux"))
        have_nmcli = bool(which("nmcli"))
        have_iw = bool(which("iw"))
        if not have_nmcli and not have_iw:
            return ScanResult(
                source="live",
                source_label=T("lbl.live"),
                error="no wireless tool found: install iw (sudo apt install iw) "
                      "or run under NetworkManager",
            )
        problems = []
        if have_nmcli:
            result = self._nmcli_scan(iface)
            if result.ok and result.networks:
                result.notes.append("source: nmcli device wifi list (signal in percent)")
                return result
            if result.error:
                problems.append(result.error)
        if have_iw:
            result = self._iw_scan(iface)
            if result.ok and result.networks:
                result.notes.append("source: iw dev %s scan (signal in dBm)" % iface)
                return result
            if result.error:
                problems.append(result.error)
        if problems:
            return ScanResult(
                source="live",
                source_label=T("lbl.live"),
                adapter=iface,
                error=" | ".join(problems),
            )
        return ScanResult(
            source="live",
            source_label=T("lbl.live"),
            adapter=iface,
            error="the scan returned no networks: the interface may be down, or no "
                  "access point is in range",
        )

    def _nmcli_scan(self, iface):
        rc, out, err = run_cmd(
            ["nmcli", "-t", "-f", "IN-USE,BSSID,SSID,CHAN,SIGNAL,SECURITY,FREQ",
             "device", "wifi", "list"], 60)
        message = (err or "").strip() or (out or "").strip()
        if rc != 0:
            low = message.lower()
            if "not running" in low or "could not" in low:
                return ScanResult(error="NetworkManager is not running")
            if "not found" in low:
                return ScanResult(error="nmcli: no Wi-Fi device")
            return ScanResult(error="nmcli: " + (message.splitlines()[0] if message else "failed"))
        return self.parse_nmcli(out, iface)

    def _iw_scan(self, iface):
        if os.geteuid() != 0 if hasattr(os, "geteuid") else False:
            pass
        rc, out, err = run_cmd(["iw", "dev", iface, "scan"], 75)
        message = (err or "").strip()
        if rc != 0:
            low = message.lower()
            if "operation not permitted" in low or "permission" in low:
                return ScanResult(
                    error="iw scan needs root: run the app with sudo, or let NetworkManager "
                          "do the scan (nmcli)")
            if "network is down" in low or "down" == low.strip():
                return ScanResult(error="the interface %s is down: sudo ip link set %s up"
                                  % (iface, iface))
            if "busy" in low:
                return ScanResult(error="the interface is busy, try again in a moment")
            return ScanResult(error="iw scan failed: " + (message.splitlines()[0] if message else "no output"))
        return self.parse_iw_scan(out, iface)
    @staticmethod
    def split_nmcli(line):
        """nmcli --terse escapes ':' inside values with a backslash."""
        parts, current, escape = [], [], False
        for ch in line:
            if escape:
                current.append(ch)
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == ":":
                parts.append("".join(current))
                current = []
            else:
                current.append(ch)
        parts.append("".join(current))
        return parts

    def parse_nmcli(self, text, iface=""):
        nets = []
        skipped = 0
        for line in text.splitlines():
            if not line.strip():
                continue
            parts = self.split_nmcli(line)
            if len(parts) < 7:
                skipped += 1
                continue
            _in_use, bssid_raw, ssid, chan, signal, security, freq = parts[:7]
            bssid = norm_mac(bssid_raw)
            if not bssid:
                skipped += 1
                continue
            chan_i = safe_int(chan)
            freq_i = safe_int(freq.split()[0]) if freq else None
            auth, enc = classify_nmcli_security(security)
            band = band_from_freq(freq_i) or band_from_channel(chan_i) or ""
            nets.append(
                Network(
                    ssid=ssid,
                    bssid=bssid,
                    auth=auth,
                    encryption=enc,
                    channel=chan_i if chan_i is not None else channel_from_freq(freq_i),
                    band=band,
                    band_source="reported" if freq_i else "derived",
                    signal=safe_int(signal),
                    freq=freq_i,
                    signal_source="nmcli-percent",
                    raw={"security": security},
                )
            )
        result = ScanResult(
            source="live", source_label=T("lbl.live"), adapter=iface, networks=nets
        )
        if skipped:
            result.notes.append("%d nmcli rows were not understood and were skipped" % skipped)
        if not nets:
            result.notes.append("nmcli returned no access points")
        return result

    def parse_iw_scan(self, text, iface=""):
        nets = []
        current = None
        section = ""

        def flush():
            if current is None:
                return
            if current["bssid"]:
                auth, enc = classify_iw_security(
                    current["privacy"], current["rsn"], current["wpa"],
                    current["suites"], current["ciphers"])
                chan = current["channel"] or channel_from_freq(current["freq"])
                nets.append(
                    Network(
                        ssid=current["ssid"],
                        bssid=current["bssid"],
                        auth=auth,
                        encryption=enc,
                        channel=chan,
                        band=band_from_freq(current["freq"]) or band_from_channel(chan) or "",
                        band_source="reported" if current["freq"] else "derived",
                        signal=dbm_to_percent(current["dbm"]),
                        signal_dbm=current["dbm"],
                        freq=current["freq"],
                        signal_source="iw-dbm",
                        radio=current["radio"],
                    )
                )

        for raw in text.splitlines():
            line = raw.rstrip()
            if line.startswith("BSS "):
                flush()
                mac_text = line[4:].split("(")[0].strip()
                current = {
                    "bssid": norm_mac(mac_text), "ssid": "", "freq": None, "dbm": None,
                    "channel": None, "privacy": False, "rsn": False, "wpa": False,
                    "suites": "", "ciphers": "", "radio": "",
                }
                section = ""
                continue
            if current is None:
                continue
            stripped = line.strip()
            low = stripped.lower()
            if stripped.startswith("freq:"):
                current["freq"] = safe_int(stripped.split(":", 1)[1].strip())
            elif stripped.startswith("signal:"):
                value = stripped.split(":", 1)[1].strip().split(" ")[0]
                dbm = safe_float(value)
                current["dbm"] = int(round(dbm)) if dbm is not None else None
            elif stripped.startswith("SSID:"):
                current["ssid"] = stripped.split(":", 1)[1].strip()
            elif stripped.startswith("capability:"):
                current["privacy"] = "privacy" in low
            elif stripped.startswith("DS Parameter set:") or stripped.startswith("ds parameter set:"):
                digits = re.findall(r"\d+", stripped)
                if digits:
                    current["channel"] = safe_int(digits[-1])
            elif low.startswith("primary channel:"):
                current["channel"] = safe_int(stripped.split(":", 1)[1].strip())
            elif stripped.startswith("RSN:"):
                current["rsn"] = True
                section = "rsn"
            elif low.startswith("he capabilities") or low.startswith("he operation"):
                current["radio"] = "802.11ax"
            elif low.startswith("vht capabilities"):
                if current["radio"] != "802.11ax":
                    current["radio"] = "802.11ac"
            elif low.startswith("ht capabilities"):
                if not current["radio"]:
                    current["radio"] = "802.11n"
            elif stripped.startswith("WPA:"):
                current["wpa"] = True
                section = "wpa"
            elif "Authentication suites:" in stripped:
                current["suites"] += " " + stripped.split(":", 1)[1].strip().lower()
            elif "Pairwise ciphers:" in stripped:
                current["ciphers"] += " " + stripped.split(":", 1)[1].strip().lower()
        flush()
        result = ScanResult(
            source="live", source_label=T("lbl.live"), adapter=iface, networks=nets
        )
        if not nets:
            result.notes.append("iw scan returned no BSS entries")
        return result
    def load_file(self, path):
        if not path or not os.path.isfile(path):
            raise FileNotFoundError(path)
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read()
        return self.parse(text, source="offline", label=os.path.basename(path))

    def parse(self, text, source="live", label=""):
        blocks = []
        current = None
        current_bss = None
        adapter_name = ""
        declared = None
        for raw_line in text.splitlines():
            if not raw_line.strip():
                continue
            stripped = raw_line.strip()
            if declared is None:
                hit = re.search(r"(\d+)\s+(?:networks?|شبك)", stripped)
                if hit:
                    declared = safe_int(hit.group(1))
            hdr = RE_BSSID_HDR.match(stripped)
            if hdr:
                if current is None:
                    current = {"ssid": "", "fields": {}, "bssids": []}
                    blocks.append(current)
                current_bss = {"bssid": norm_mac(hdr.group(2)), "fields": {}}
                current["bssids"].append(current_bss)
                continue
            hdr = RE_SSID_HDR.match(stripped)
            if hdr:
                current = {"ssid": hdr.group(2).strip(), "fields": {}, "bssids": []}
                blocks.append(current)
                current_bss = None
                continue
            label_text, value = split_field(stripped)
            if label_text is None:
                continue
            if not adapter_name and (
                "interface" in label_text.lower() or "واجهة" in label_text
            ):
                adapter_name = value
                continue
            if current is None:
                continue
            target = current_bss["fields"] if current_bss is not None else current["fields"]
            target[label_text] = value
        nets = []
        for block in blocks:
            if not block["bssids"]:
                nets.append(self._build(block["ssid"], "", block["fields"], {}))
                continue
            for bss in block["bssids"]:
                nets.append(self._build(block["ssid"], bss["bssid"], block["fields"], bss["fields"]))
        for net in nets:
            if net.channel is not None and not net.band:
                derived = band_from_channel(net.channel)
                if derived:
                    net.band = derived
                    net.band_source = "derived"
        result = ScanResult(
            source=source,
            source_label=label or (T("lbl.live") if source == "live" else T("lbl.offline")),
            adapter=adapter_name,
            networks=nets,
            raw_text=text,
        )
        if declared is not None and declared != len([n for n in nets if n.bssid]):
            result.notes.append(
                "netsh declared %s visible networks; %s BSSID entries were parsed"
                % (declared, len([n for n in nets if n.bssid]))
            )
        if not nets:
            result.notes.append("no SSID entries were found in this output")
        return result

    def _build(self, ssid, bssid, net_fields, bss_fields):
        net = Network(ssid=ssid, bssid=bssid)
        for label_text, value in net_fields.items():
            low = label_text.lower()
            if "type" in low or "نوع" in low:
                net.network_type = value
            elif self._is_auth(value, low):
                net.auth = value
            else:
                enc = ENC_VALUES.get(value.strip().lower())
                if enc or "encrypt" in low or "تشفير" in low:
                    net.encryption = enc or value
                else:
                    net.raw[label_text] = value
        for label_text, value in bss_fields.items():
            low = label_text.lower()
            if is_mac(value):
                net.bssid = norm_mac(value)
            elif value.endswith("%") and safe_int(value[:-1]) is not None:
                net.signal = safe_int(value[:-1])
            elif low.endswith("band") or "التردد" in low or value.lower().endswith("ghz"):
                net.band = value.strip()
                net.band_source = "reported"
            elif value.lower().startswith("802.11"):
                net.radio = value.strip()
            elif safe_int(value) is not None and 1 <= safe_int(value) <= 233:
                net.channel = safe_int(value)
            else:
                net.raw[label_text] = value
        if not net.auth:
            net.auth = ""
        return net

    @staticmethod
    def _is_auth(value, low_label):
        if "auth" in low_label or "مصادقة" in low_label:
            return True
        return any(hint in value.strip().lower() for hint in AUTH_HINTS)


def classify_nmcli_security(security):
    """nmcli prints a space separated list such as 'WPA1 WPA2' or 'WPA2 802.1X'."""
    text = (security or "").strip()
    low = text.lower()
    if not low or low in ("--", "open", "none"):
        return ("Open", "None")
    if "wep" in low:
        return ("WEP", "WEP")
    if "802.1x" in low or "enterprise" in low:
        if "wpa3" in low:
            return ("WPA3-Enterprise", "CCMP")
        return ("WPA2-Enterprise", "CCMP")
    if "wpa3" in low and "wpa2" in low:
        return ("WPA2/WPA3-Personal", "CCMP")
    if "wpa3" in low:
        return ("WPA3-Personal", "CCMP")
    if "wpa2" in low:
        return ("WPA2-Personal", "CCMP")
    if "wpa" in low:
        return ("WPA-Personal", "TKIP")
    return (text, "")


def classify_iw_security(privacy, rsn, wpa, suites, ciphers):
    """Turn the iw scan capability/RSN/WPA lines into the same auth strings netsh uses."""
    if not privacy:
        return ("Open", "None")
    if rsn:
        suite_text = suites or ""
        if "sae" in suite_text and "psk" in suite_text:
            auth = "WPA2/WPA3-Personal"
        elif "sae" in suite_text:
            auth = "WPA3-Personal"
        elif "802.1x" in suite_text:
            auth = "WPA2-Enterprise"
        elif "psk" in suite_text:
            auth = "WPA2-Personal"
        else:
            auth = "WPA2"
        cipher_text = ciphers or ""
        if "tkip" in cipher_text and "ccmp" not in cipher_text:
            enc = "TKIP"
        elif "ccmp" in cipher_text:
            enc = "CCMP"
        elif "gcmp" in cipher_text:
            enc = "GCMP"
        else:
            enc = ""
        return (auth, enc)
    if wpa:
        return ("WPA-Personal", "TKIP")
    return ("WEP", "WEP")


def linux_wireless_iface():
    """Find a wireless interface from sysfs, then from iw if sysfs says nothing."""
    try:
        names = os.listdir("/sys/class/net")
    except OSError:
        names = []
    for name in names:
        if os.path.isdir("/sys/class/net/%s/wireless" % name) or os.path.isdir(
            "/sys/class/net/%s/phy80211" % name
        ):
            return name
    if which("iw"):
        rc, out, _ = run_cmd(["iw", "dev"], 10)
        if rc == 0:
            for line in (out or "").splitlines():
                line = line.strip()
                if line.startswith("Interface "):
                    return line.split(" ", 1)[1].strip()
    return ""


# --------------------------------------------------------- adapter engine
class AdapterEngine:
    """Reports what the OS says about the wireless hardware. Nothing invented."""

    def detect_linux(self):
        """Everything the kernel and iw will tell us, nothing assumed."""
        adapters, notes = [], []
        name = linux_wireless_iface()
        if not name:
            notes.append(T("msg.no_wireless_linux"))
            return adapters, notes
        adapter = Adapter(name=name)
        base = "/sys/class/net/%s" % name
        try:
            with open(base + "/address") as handle:
                adapter.mac = norm_mac(handle.read().strip())
        except OSError:
            pass
        try:
            with open(base + "/operstate") as handle:
                adapter.state = handle.read().strip()
        except OSError:
            pass
        driver_link = base + "/device/driver"
        try:
            adapter.driver = os.path.basename(os.path.realpath(driver_link)) if os.path.exists(
                driver_link) else ""
        except OSError:
            adapter.driver = ""
        adapter.monitor = "unknown"

        if which("iw"):
            _, dev_out, _ = run_cmd(["iw", "dev"], 15)
            if dev_out.strip():
                parsed = self.parse_iw_dev(dev_out, name)
                for key in ("mac", "state", "channel"):
                    if parsed.get(key):
                        setattr(adapter, key, parsed[key])
                if parsed.get("type"):
                    adapter.notes.append("interface type: %s" % parsed["type"])
                if parsed.get("freq"):
                    adapter.bands = [band_from_freq(parsed["freq"]) or ""]
                    adapter.bands_source = "current channel reported by iw dev"
            _, list_out, list_err = run_cmd(["iw", "list"], 20)
            if list_out.strip():
                info = self.parse_iw_list(list_out)
                if info["bands"]:
                    adapter.bands = info["bands"]
                    adapter.bands_source = "reported by iw list"
                adapter.standards = info["standards"]
                if info["modes"]:
                    adapter.notes.append("interface modes: " + ", ".join(info["modes"]))
                    adapter.monitor = "yes" if "monitor" in info["modes"] else "no"
            elif list_err.strip():
                notes.append("iw list: " + list_err.strip().splitlines()[0])
        else:
            notes.append("iw is not installed: sudo apt install iw (scanning and capability "
                         "reporting then fall back to nmcli)")
            if which("nmcli"):
                rc, out, _ = run_cmd(
                    ["nmcli", "-t", "-f", "GENERAL.DRIVER,GENERAL.HWADDR,GENERAL.STATE",
                     "device", "show", name], 15)
                if rc == 0 and out.strip():
                    fields = {}
                    for line in out.splitlines():
                        if ":" in line:
                            key, value = line.split(":", 1)
                            fields[key] = value
                    adapter.driver = adapter.driver or fields.get("GENERAL.DRIVER", "")
                    adapter.mac = adapter.mac or norm_mac(fields.get("GENERAL.HWADDR", ""))
                    adapter.state = fields.get("GENERAL.STATE", adapter.state)
        if adapter.monitor == "unknown":
            adapter.notes.append(
                "monitor mode could not be read from the kernel: install iw and check the "
                "interface modes it lists")
        adapters.append(adapter)
        return adapters, notes

    @staticmethod
    def parse_iw_dev(text, name=""):
        info = {}
        current = None
        for raw in text.splitlines():
            line = raw.strip()
            if line.startswith("Interface "):
                current = line.split(" ", 1)[1].strip()
                continue
            if name and current and current != name:
                continue
            if line.startswith("addr "):
                info["mac"] = norm_mac(line.split(" ", 1)[1])
            elif line.startswith("type "):
                info["type"] = line.split(" ", 1)[1].strip()
            elif line.startswith("channel "):
                parts = line.split()
                info["channel"] = safe_int(parts[1]) if len(parts) > 1 else None
                match = re.search(r"\((\d+) MHz\)", line)
                if match:
                    info["freq"] = safe_int(match.group(1))
        return info

    @staticmethod
    def parse_iw_list(text):
        bands, modes, standards = [], [], []
        band_map = {"1": "2.4 GHz", "2": "5 GHz", "4": "6 GHz"}
        in_modes = False
        for raw in text.splitlines():
            line = raw.strip()
            if line.startswith("Band "):
                key = line.split()[1].rstrip(":")
                band = band_map.get(key)
                if band and band not in bands:
                    bands.append(band)
                    if band == "2.4 GHz" and "802.11b/g/n" not in standards:
                        standards.append("802.11b/g/n")
                    if band == "5 GHz" and "802.11a/n/ac" not in standards:
                        standards.append("802.11a/n/ac")
                    if band == "6 GHz" and "802.11ax (6 GHz)" not in standards:
                        standards.append("802.11ax (6 GHz)")
                in_modes = False
                continue
            if line.startswith("Supported interface modes"):
                in_modes = True
                continue
            if in_modes:
                if line.startswith("*"):
                    mode = line.lstrip("* ").strip()
                    if mode:
                        modes.append(mode)
                    continue
                if line:
                    in_modes = False
        return {"bands": bands, "modes": modes, "standards": standards}

    def detect(self):
        adapters, notes = [], []
        if is_windows():
            rc, out, err = run_cmd(["netsh", "wlan", "show", "interfaces"], 20)
            if rc == 0:
                adapters = self.parse_interfaces(out)
            elif err.strip():
                notes.append(err.strip())
            rc2, out2, err2 = run_cmd(["netsh", "wlan", "show", "drivers"], 25)
            if rc2 == 0:
                self.merge_drivers(adapters, out2)
            elif err2.strip():
                notes.append(err2.strip())
            for adapter in adapters:
                adapter.monitor = "no"
                adapter.notes.append(T("msg.monitor_win"))
            if not adapters:
                notes.append(T("msg.no_adapter"))
        elif is_linux():
            adapters, linux_notes = self.detect_linux()
            notes.extend(linux_notes)
        else:
            notes.append(T("msg.unsupported_platform"))
        return adapters, notes

    def parse_interfaces(self, text):
        adapters = []
        current = None
        for raw in text.splitlines():
            if not raw.strip():
                continue
            label_text, value = split_field(raw.strip())
            if label_text is None:
                continue
            low = label_text.lower()
            if ("name" in low or "اسم" in low) and current is None:
                current = Adapter(name=value)
                adapters.append(current)
                continue
            if current is None:
                current = Adapter()
                adapters.append(current)
            if "description" in low or "وصف" in low:
                current.description = value
            elif "guid" in low:
                current.notes.append("GUID: " + value)
            elif "physical" in low or "فعلي" in low:
                current.mac = norm_mac(value)
            elif "state" in low or "حالة" in low:
                current.state = value
            elif low == "ssid":
                current.ssid = value
            elif "bssid" in low:
                current.bssid = norm_mac(value)
            elif "radio type" in low or "نوع الراديو" in low:
                current.radio = value
            elif "signal" in low or "إشارة" in low:
                current.signal = value
            elif "channel" in low or "قناة" in low:
                current.channel = value
            else:
                current.notes.append("%s: %s" % (label_text, value))
        return adapters

    def merge_drivers(self, adapters, text):
        blocks, current = [], None
        for raw in text.splitlines():
            if not raw.strip():
                continue
            label_text, value = split_field(raw.strip())
            if label_text is None:
                continue
            low = label_text.lower()
            if low.startswith("interface") or low.startswith("اسم"):
                current = {"name": value, "fields": {}}
                blocks.append(current)
                continue
            if current is not None:
                current["fields"][low] = value
        for block in blocks:
            target = None
            for adapter in adapters:
                if adapter.name.strip() == block["name"].strip():
                    target = adapter
                    break
            if target is None:
                target = Adapter(name=block["name"])
                adapters.append(target)
            for key, value in block["fields"].items():
                if "radio types" in key or "أنواع الراديو" in key:
                    target.standards = re.findall(r"802\.11[a-zA-Z]+", value)
                elif "version" in key:
                    target.driver_version = value
                elif key.startswith("date"):
                    target.driver_date = value
                elif "vendor" in key or "provider" in key:
                    target.vendor = value
                elif key.startswith("driver"):
                    target.driver = value
                elif "hosted network" in key:
                    target.hosted_network = value
            if target.standards:
                std = [s.lower() for s in target.standards]
                bands = []
                if "802.11b" in std or "802.11g" in std:
                    bands.append("2.4 GHz")
                if "802.11a" in std:
                    bands.append("5 GHz")
                if "802.11n" in std:
                    bands.extend(["2.4 GHz", "5 GHz"])
                if "802.11ac" in std:
                    bands.append("5 GHz")
                if "802.11ax" in std:
                    bands.extend(["2.4 GHz", "5 GHz", "6 GHz (only if the radio supports it)"])
                unique = []
                for band in bands:
                    if band not in unique:
                        unique.append(band)
                target.bands = unique
                target.bands_source = "derived from the radio types the driver reports"


# ------------------------------------------------------- assessment engine
class AssessmentEngine:
    """Turns observed beacon fields into findings. Evidence or nothing."""

    def assess(self, networks):
        findings = []
        for net in networks:
            findings.extend(self._per_network(net))
        findings.extend(self._cross_network(networks))
        findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.ssid or "~", f.bssid))
        return findings

    def _per_network(self, net):
        auth = (net.auth or "").lower()
        enc = (net.encryption or "").lower()
        found = []

        def add(rule, severity):
            found.append(
                Finding(
                    rule_id=rule,
                    severity=severity,
                    ssid=net.display_ssid,
                    bssid=net.bssid,
                    evidence=net.evidence(),
                )
            )

        if not auth and not enc:
            add("noinfo", "info")
            return found
        if "wep" in auth or "wep" in enc:
            add("wep", "critical")
        if "tkip" in enc:
            add("tkip", "high")
        if "owe" in auth:
            add("owe", "info")
        if "open" in auth and ("none" in enc or not enc):
            add("open", "critical")
        elif "open" in auth and "wpa" not in auth:
            add("open", "critical")
        if "wpa3" in auth and "wpa2" in auth:
            add("wpa3trans", "low")
        elif "wpa3" in auth and "enterprise" not in auth:
            add("wpa3ok", "info")
        if "wpa" in auth and "wpa2" not in auth and "wpa3" not in auth:
            add("wpa1", "high")
        if "enterprise" in auth or "802.1x" in auth:
            add("enterprise", "medium")
        if net.hidden:
            add("hidden", "low")
        return found

    def _cross_network(self, networks):
        found = []
        by_ssid = {}
        by_bssid = {}
        for net in networks:
            if net.ssid.strip():
                by_ssid.setdefault(net.ssid.strip(), []).append(net)
            if net.bssid:
                by_bssid.setdefault(net.bssid, []).append(net)
        for ssid, group in by_ssid.items():
            settings = {(n.auth or "", n.encryption or "") for n in group}
            if len(settings) > 1:
                evidence = []
                for net in group:
                    evidence.append(
                        "BSSID %s -> Authentication: %s, Encryption: %s"
                        % (net.bssid or "?", net.auth or "?", net.encryption or "?")
                    )
                found.append(
                    Finding(
                        rule_id="ssid_split",
                        severity="high",
                        ssid=ssid,
                        bssid=", ".join(sorted({n.bssid for n in group if n.bssid})),
                        evidence=evidence,
                    )
                )
        for bssid, group in by_bssid.items():
            names = {n.ssid.strip() for n in group if n.ssid.strip()}
            if len(names) > 1:
                found.append(
                    Finding(
                        rule_id="bssid_conflict",
                        severity="medium",
                        ssid=", ".join(sorted(names)),
                        bssid=bssid,
                        evidence=["BSSID %s advertises: %s" % (bssid, ", ".join(sorted(names)))],
                    )
                )
            if len(group) > 1:
                found.append(
                    Finding(
                        rule_id="dup_bssid",
                        severity="medium",
                        ssid=", ".join(sorted({n.ssid for n in group})) or "?",
                        bssid=bssid,
                        evidence=[
                            "BSSID %s appears %d times in this scan" % (bssid, len(group)),
                            "channels: %s"
                            % ", ".join(str(n.channel) for n in group if n.channel is not None),
                        ],
                    )
                )
        return found


# ------------------------------------------------------- local network
IFACE_KEYWORDS = (
    ("dhcp server", "dhcp_server"),
    ("خادم dhcp", "dhcp_server"),
    ("dhcp enabled", "dhcp_enabled"),
    ("تمكين dhcp", "dhcp_enabled"),
    ("lease obtained", "lease_obtained"),
    ("تم الحصول على", "lease_obtained"),
    ("lease expires", "lease_expires"),
    ("انتهاء صلاحية", "lease_expires"),
    ("default gateway", "gateway"),
    ("البوابة الافتراضية", "gateway"),
    ("dns servers", "dns"),
    ("خوادم dns", "dns"),
    ("physical address", "mac"),
    ("العنوان الفعلي", "mac"),
    ("description", "description"),
    ("الوصف", "description"),
    ("media state", "media_state"),
    ("حالة الوسائط", "media_state"),
    ("ipv4 address", "ipv4"),
    ("ip address", "ipv4"),
    ("عنوان ipv4", "ipv4"),
    ("autoconfiguration ipv4", "ipv4_auto"),
)


class LocalNetEngine:
    """Gateway, DNS, DHCP and the ARP table, straight from the OS."""

    def collect_live(self):
        if is_windows():
            rc, out, err = run_cmd(["ipconfig", "/all"], 30)
            if rc != 0 and not out.strip():
                return LocalNetResult(error=(err or "ipconfig failed").strip())
            result = LocalNetResult(interfaces=self.parse_ipconfig(out))
            rc2, arp_out, arp_err = run_cmd(["arp", "-a"], 20)
            if rc2 == 0:
                result.arp = self.parse_arp(arp_out)
            elif arp_err.strip():
                result.error = arp_err.strip()
            return result
        if is_linux():
            return self._collect_linux()
        return LocalNetResult(error=T("msg.unsupported_platform"))

    def _collect_linux(self):
        result = LocalNetResult()
        if not which("ip"):
            result.error = "the `ip` tool is not installed, so the local network cannot be read"
            return result
        _, addr_out, _ = run_cmd(["ip", "-o", "-4", "addr", "show"], 15)
        for line in (addr_out or "").splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            name = parts[1]
            inet = parts[3]
            iface = None
            for existing in result.interfaces:
                if existing.name == name:
                    iface = existing
                    break
            if iface is None:
                iface = IfaceInfo(name=name)
                result.interfaces.append(iface)
            iface.ipv4.append(inet)
        _, route_out, _ = run_cmd(["ip", "route", "show", "default"], 15)
        for line in (route_out or "").splitlines():
            parts = line.split()
            if "via" in parts and "dev" in parts:
                gateway = parts[parts.index("via") + 1]
                dev = parts[parts.index("dev") + 1]
                for iface in result.interfaces:
                    if iface.name == dev:
                        iface.gateway.append(gateway)
        _, neigh_out, _ = run_cmd(["ip", "neigh", "show"], 15)
        for line in (neigh_out or "").splitlines():
            parts = line.split()
            if len(parts) >= 5 and parts[1] == "dev":
                ip = parts[0]
                mac = parts[4] if len(parts) > 4 else ""
                state = parts[-1]
                result.arp.append(
                    ArpEntry(
                        ip=ip,
                        mac=norm_mac(mac) if is_mac(mac) else "",
                        kind=state,
                        iface_ip=parts[2],
                        system=mac.lower() in ("ff:ff:ff:ff:ff:ff", ""),
                    )
                )
        result.error = (
            "DNS and DHCP lease details come from ipconfig on Windows; on Linux this build "
            "shows addresses, routes and the neighbour table only."
        )
        return result

    def parse_ipconfig(self, text):
        interfaces = []
        current = None
        last_key = None
        for raw in text.splitlines():
            if not raw.strip():
                continue
            if not raw[:1].isspace():
                current = IfaceInfo(name=raw.strip().rstrip(":"))
                interfaces.append(current)
                last_key = None
                continue
            if current is None:
                continue
            stripped = raw.strip()
            if looks_like_ip(stripped) and last_key in ("dns", "gateway", "ipv4"):
                getattr(current, last_key).append(stripped)
                continue
            label_text, value = split_field(stripped)
            if label_text is None:
                continue
            low = label_text.lower().replace(" ", "")
            field_name = None
            for needle, name in IFACE_KEYWORDS:
                if needle.replace(" ", "") in low:
                    field_name = name
                    break
            if field_name in ("dns", "gateway"):
                bucket = getattr(current, field_name)
                if value:
                    bucket.append(value.split("(")[0].strip())
                last_key = field_name
                continue
            if field_name in ("ipv4", "ipv4_auto"):
                if value:
                    current.ipv4.append(value.split("(")[0].strip())
                last_key = "ipv4"
                continue
            if field_name:
                clean = value.split("(")[0].strip()
                if field_name == "mac":
                    clean = norm_mac(clean)
                setattr(current, field_name, clean)
                last_key = None
                continue
            if is_mac(value) and not current.mac:
                current.mac = norm_mac(value)
            if len(current.unknown_labels) < 40:
                current.unknown_labels.append(label_text)
            last_key = None
        for iface in interfaces:
            blob = (iface.name + " " + iface.description).lower()
            iface.wireless = any(
                token in blob for token in ("wi-fi", "wireless", "802.11", "لاسلكي", "wlan")
            )
        return [iface for iface in interfaces if iface.ipv4 or iface.gateway or iface.wireless]

    def parse_arp(self, text):
        entries = []
        iface_ip = ""
        for raw in text.splitlines():
            if not raw.strip():
                continue
            stripped = raw.strip()
            head = re.match(r"^(?:Interface|واجهة)\s*:?\s*(\d+\.\d+\.\d+\.\d+)", stripped)
            if head:
                iface_ip = head.group(1)
                continue
            parts = stripped.split()
            if len(parts) < 2:
                continue
            if not is_ipv4(parts[0]):
                continue
            mac_raw = parts[1]
            if not is_mac(mac_raw):
                continue
            mac = norm_mac(mac_raw)
            kind = parts[2] if len(parts) > 2 else ""
            ip = parts[0]
            system = (
                mac == "ff:ff:ff:ff:ff:ff"
                or mac.startswith("01:00:5e")
                or mac.startswith("33:33")
                or ip.startswith("224.")
                or ip.startswith("239.")
                or ip == "255.255.255.255"
            )
            entries.append(ArpEntry(ip=ip, mac=mac, kind=kind, iface_ip=iface_ip, system=system))
        return entries


# --------------------------------------------------------- packet analysis
import collections


class PcapError(Exception):
    pass


PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}
LINKTYPE_NAMES = {
    0: "NULL",
    1: "EN10MB (Ethernet)",
    101: "RAW IP",
    105: "IEEE802_11",
    113: "LINUX_SLL",
    127: "IEEE802_11_RADIOTAP",
    276: "LINUX_SLL2",
}
SUPPORTED_LINKTYPES = {0, 1, 101, 113}
DHCP_TYPES = {
    1: "DISCOVER",
    2: "OFFER",
    3: "REQUEST",
    4: "DECLINE",
    5: "ACK",
    6: "NAK",
    7: "RELEASE",
    8: "INFORM",
}
DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}


class PcapAnalysis:
    def __init__(self):
        self.path = ""
        self.fmt = ""
        self.linktype = None
        self.linktype_name = ""
        self.packet_count = 0
        self.bytes_total = 0
        self.first_ts = None
        self.last_ts = None
        self.protocols = collections.Counter()
        self.talkers = collections.defaultdict(lambda: [0, 0])
        self.conversations = collections.Counter()
        self.dns_queries = collections.Counter()
        self.dns_types = collections.Counter()
        self.dns_responses = 0
        self.dhcp_events = []
        self.unsupported = 0
        self.truncated = False
        self.notes = []

    @property
    def duration(self):
        if self.first_ts is None or self.last_ts is None:
            return 0.0
        return max(0.0, self.last_ts - self.first_ts)

    def top_talkers(self, limit=10):
        rows = sorted(self.talkers.items(), key=lambda kv: kv[1][1], reverse=True)
        return [(ip, data[0], data[1]) for ip, data in rows[:limit]]

    def top_conversations(self, limit=10):
        return self.conversations.most_common(limit)


def _read_dns_name(data, offset):
    labels = []
    jumps = 0
    while True:
        if offset >= len(data):
            return None, offset
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                return None, offset
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if jumps > 8:
                return None, offset
            jumps += 1
            name, _ = _read_dns_name(data, pointer)
            if name:
                labels.append(name)
            offset += 2
            break
        offset += 1
        if offset + length > len(data):
            return None, offset
        labels.append(data[offset : offset + length].decode("latin-1", "replace"))
        offset += length
    return ".".join(labels), offset


def parse_dns(payload):
    if len(payload) < 12:
        return None
    _, flags, qdcount = struct.unpack("!HHH", payload[:6])
    response = bool(flags & 0x8000)
    names = []
    offset = 12
    for _ in range(min(qdcount, 16)):
        name, offset = _read_dns_name(payload, offset)
        if name is None or offset + 4 > len(payload):
            break
        qtype = struct.unpack("!H", payload[offset : offset + 2])[0]
        offset += 4
        names.append((name, qtype))
    return {"response": response, "names": names}


def parse_dhcp(payload):
    if len(payload) < 240:
        return None
    op = payload[0]
    chaddr = ":".join("%02x" % byte for byte in payload[28:34])
    cookie = payload[236:240]
    info = {"op": op, "mac": chaddr, "type": None, "hostname": "", "requested": "", "server": ""}
    if cookie != b"\x63\x82\x53\x63":
        return info
    offset = 240
    while offset < len(payload):
        code = payload[offset]
        if code == 255:
            break
        if code == 0:
            offset += 1
            continue
        if offset + 1 >= len(payload):
            break
        length = payload[offset + 1]
        value = payload[offset + 2 : offset + 2 + length]
        if code == 53 and value:
            info["type"] = DHCP_TYPES.get(value[0], "TYPE %d" % value[0])
        elif code == 12:
            info["hostname"] = value.decode("latin-1", "replace")
        elif code == 50 and len(value) == 4:
            info["requested"] = socket.inet_ntoa(value)
        elif code == 54 and len(value) == 4:
            info["server"] = socket.inet_ntoa(value)
        offset += 2 + length
    return info


def decode_frame(linktype, data, acc):
    """Decode one frame into (protocol, src, dst, extra) or None if unsupported."""
    if linktype == 1:
        if len(data) < 14:
            return None
        ethertype = struct.unpack("!H", data[12:14])[0]
        offset = 14
        while ethertype in (0x8100, 0x88A8):
            if len(data) < offset + 4:
                return None
            ethertype = struct.unpack("!H", data[offset + 2 : offset + 4])[0]
            offset += 4
        payload = data[offset:]
    elif linktype == 101:
        payload = data
        if not payload:
            return None
        version = payload[0] >> 4
        ethertype = 0x0800 if version == 4 else (0x86DD if version == 6 else 0)
    elif linktype == 113:
        if len(data) < 16:
            return None
        ethertype = struct.unpack("!H", data[14:16])[0]
        payload = data[16:]
    elif linktype == 0:
        if len(data) < 4:
            return None
        family = struct.unpack("<I", data[:4])[0]
        ethertype = 0x0800 if family == 2 else (0x86DD if family in (10, 24, 28, 30) else 0)
        payload = data[4:]
    else:
        return None
    if ethertype == 0x0806:
        return ("ARP", "-", "-", {})
    if ethertype == 0x86DD:
        return _decode_ipv6(payload, acc)
    if ethertype != 0x0800:
        return ("Ethernet/0x%04x" % ethertype, "-", "-", {})
    return _decode_ipv4(payload, acc)


def _decode_ipv4(payload, acc):
    if len(payload) < 20:
        return None
    ihl = (payload[0] & 0x0F) * 4
    if ihl < 20 or len(payload) < ihl:
        return None
    proto = payload[9]
    src = socket.inet_ntoa(payload[12:16])
    dst = socket.inet_ntoa(payload[16:20])
    frag_offset = struct.unpack("!H", payload[6:8])[0] & 0x1FFF
    l4 = payload[ihl:]
    if frag_offset:
        return ("IPv4 fragment", src, dst, {})
    if proto == 6:
        return _decode_tcp(l4, src, dst)
    if proto == 17:
        return _decode_udp(l4, src, dst, acc)
    if proto == 1:
        return ("ICMP", src, dst, {})
    return ("IP proto %d" % proto, src, dst, {})


def _decode_ipv6(payload, acc):
    if len(payload) < 40:
        return None
    nxt = payload[6]
    src = socket.inet_ntop(socket.AF_INET6, payload[8:24])
    dst = socket.inet_ntop(socket.AF_INET6, payload[24:40])
    l4 = payload[40:]
    if nxt == 6:
        return _decode_tcp(l4, src, dst)
    if nxt == 17:
        return _decode_udp(l4, src, dst, acc)
    if nxt == 58:
        return ("ICMPv6", src, dst, {})
    return ("IPv6 next header %d" % nxt, src, dst, {})


def _decode_tcp(l4, src, dst):
    if len(l4) < 4:
        return ("TCP", src, dst, {})
    sport, dport = struct.unpack("!HH", l4[:4])
    return ("TCP", src, dst, {"sport": sport, "dport": dport})


def _decode_udp(l4, src, dst, acc):
    if len(l4) < 8:
        return ("UDP", src, dst, {})
    sport, dport, length = struct.unpack("!HHH", l4[:6])
    body = l4[8:]
    if 53 in (sport, dport):
        parsed = parse_dns(body)
        if parsed:
            for name, qtype in parsed["names"]:
                if parsed["response"]:
                    continue
                acc.dns_queries[name] += 1
                acc.dns_types[DNS_TYPES.get(qtype, str(qtype))] += 1
            if parsed["response"]:
                acc.dns_responses += 1
            return ("DNS", src, dst, {"sport": sport, "dport": dport})
        return ("DNS", src, dst, {"sport": sport, "dport": dport})
    if 67 in (sport, dport) or 68 in (sport, dport):
        parsed = parse_dhcp(body)
        if parsed and parsed.get("type"):
            parsed["src"] = src
            parsed["dst"] = dst
            acc.dhcp_events.append(parsed)
        return ("DHCP", src, dst, {"sport": sport, "dport": dport})
    return ("UDP", src, dst, {"sport": sport, "dport": dport})


class PcapEngine:
    """Reads real capture files with no external dependency."""

    MAX_PACKETS = 300000

    def analyse(self, path, progress=None):
        if not path or not os.path.isfile(path):
            raise PcapError("file not found: %s" % path)
        acc = PcapAnalysis()
        acc.path = path
        with open(path, "rb") as handle:
            head = handle.read(4)
        if head in PCAP_MAGICS:
            self._read_pcap(path, head, acc, progress)
        elif head == b"\x0a\x0d\x0d\x0a":
            self._read_pcapng(path, acc, progress)
        else:
            raise PcapError(
                "this file is not a pcap or pcapng capture (first bytes: %s)" % head.hex()
            )
        if acc.linktype not in SUPPORTED_LINKTYPES:
            acc.notes.append(
                "link type %s is not decoded by this build; only Ethernet, RAW IP, NULL and LINUX_SLL frames are read"
                % acc.linktype_name
            )
        if acc.unsupported:
            acc.notes.append("%d frames were not decoded (unsupported link type)" % acc.unsupported)
        if acc.truncated:
            acc.notes.append(
                "stopped after %d packets to keep the app responsive; numbers cover that part only"
                % self.MAX_PACKETS
            )
        return acc

    def _read_pcap(self, path, magic, acc, progress):
        endian, scale = PCAP_MAGICS[magic]
        with open(path, "rb") as handle:
            handle.read(4)  # the magic was already inspected by analyse()
            rest = handle.read(20)
            if len(rest) < 20:
                raise PcapError("truncated pcap global header")
            acc.fmt = "pcap"
            acc.linktype = struct.unpack(endian + "I", rest[16:20])[0]
            acc.linktype_name = LINKTYPE_NAMES.get(acc.linktype, "linktype %s" % acc.linktype)
            record_header = struct.Struct(endian + "IIII")
            while True:
                header = handle.read(16)
                if len(header) < 16:
                    break
                ts_sec, ts_frac, incl_len, _orig = record_header.unpack(header)
                data = handle.read(incl_len)
                if len(data) < incl_len:
                    acc.notes.append("the file ends in the middle of a packet")
                    break
                self._consume(acc, ts_sec + ts_frac * scale, data, progress)
                if acc.truncated:
                    break

    def _read_pcapng(self, path, acc, progress):
        acc.fmt = "pcapng"
        with open(path, "rb") as handle:
            endian = "<"
            interfaces = []
            while True:
                header = handle.read(8)
                if len(header) < 8:
                    break
                block_type = struct.unpack(endian + "I", header[:4])[0]
                if block_type == 0x0A0D0D0A:
                    body = handle.read(4)
                    if len(body) < 4:
                        break
                    if body == b"\x4d\x3c\x2b\x1a":
                        endian = "<"
                    elif body == b"\x1a\x2b\x3c\x4d":
                        endian = ">"
                    total_length = struct.unpack(endian + "I", header[4:8])[0]
                    if total_length < 16:
                        raise PcapError("corrupt section header in pcapng")
                    handle.read(total_length - 12)
                    continue
                total_length = struct.unpack(endian + "I", header[4:8])[0]
                if total_length < 12 or total_length > 64 * 1024 * 1024:
                    acc.notes.append("a pcapng block declared an impossible length; stopped there")
                    break
                body = handle.read(total_length - 12)
                handle.read(4)
                if block_type == 1 and len(body) >= 8:
                    linktype = struct.unpack(endian + "H", body[:2])[0]
                    interfaces.append(linktype)
                    if acc.linktype is None:
                        acc.linktype = linktype
                        acc.linktype_name = LINKTYPE_NAMES.get(linktype, "linktype %s" % linktype)
                elif block_type == 6 and len(body) >= 20:
                    iface_id, ts_high, ts_low, caplen, _orig = struct.unpack(
                        endian + "IIIII", body[:20]
                    )
                    data = body[20 : 20 + caplen]
                    ts = ((ts_high << 32) | ts_low) / 1e6
                    self._consume(acc, ts, data, progress)
                    if acc.truncated:
                        break
                elif block_type == 3 and len(body) >= 4:
                    orig_len = struct.unpack(endian + "I", body[:4])[0]
                    data = body[4 : 4 + orig_len]
                    self._consume(acc, None, data, progress)
                    if acc.truncated:
                        break
                elif block_type == 2 and len(body) >= 20:
                    _iid, _drops, ts_high, ts_low, caplen, _orig = struct.unpack(
                        endian + "HHIIII", body[:20]
                    )
                    data = body[20 : 20 + caplen]
                    ts = ((ts_high << 32) | ts_low) / 1e6
                    self._consume(acc, ts, data, progress)
                    if acc.truncated:
                        break
        if acc.linktype is None:
            raise PcapError("this pcapng file has no interface description block")

    def _consume(self, acc, ts, data, progress):
        if acc.packet_count >= self.MAX_PACKETS:
            acc.truncated = True
            return
        acc.packet_count += 1
        acc.bytes_total += len(data)
        if ts is not None:
            if acc.first_ts is None:
                acc.first_ts = ts
            acc.last_ts = ts
        decoded = decode_frame(acc.linktype, data, acc)
        if decoded is None:
            acc.unsupported += 1
            return
        proto, src, dst, _extra = decoded
        acc.protocols[proto] += 1
        if src and src != "-":
            acc.talkers[src][0] += 1
            acc.talkers[src][1] += len(data)
        if src and dst and src != "-" and dst != "-":
            acc.conversations[(src, dst)] += 1
        if progress and acc.packet_count % 5000 == 0:
            progress(acc.packet_count)


# -------------------------------------------------------------- storage
SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    source TEXT,
    adapter TEXT,
    network_count INTEGER,
    finding_count INTEGER,
    note TEXT
);
CREATE TABLE IF NOT EXISTS access_points (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    ssid TEXT, bssid TEXT, auth TEXT, enc TEXT,
    signal INTEGER, channel INTEGER, band TEXT, radio TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    rule_id TEXT, severity TEXT, ssid TEXT, bssid TEXT, evidence TEXT
);
CREATE TABLE IF NOT EXISTS monitor_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT, kind TEXT, ssid TEXT, bssid TEXT, detail TEXT
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
CREATE INDEX IF NOT EXISTS idx_ap_scan ON access_points(scan_id);
CREATE INDEX IF NOT EXISTS idx_find_scan ON findings(scan_id);
"""


class Storage:
    """SQLite history. One connection per call keeps it thread safe."""

    def __init__(self, path=None):
        self.path = path or os.path.join(app_data_dir(), "abuelFotouh.db")
        self._init()

    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    def _init(self):
        with self._connect() as conn:
            conn.executescript(SCHEMA)

    def save_scan(self, scan, findings):
        with self._connect() as conn:
            cursor = conn.execute(
                "INSERT INTO scans (ts, source, adapter, network_count, finding_count, note) "
                "VALUES (?,?,?,?,?,?)",
                (
                    scan.ts,
                    scan.source_label or scan.source,
                    scan.adapter or "",
                    len(scan.networks),
                    len(findings),
                    "; ".join(scan.notes)[:500],
                ),
            )
            scan_id = cursor.lastrowid
            conn.executemany(
                "INSERT INTO access_points (scan_id, ssid, bssid, auth, enc, signal, channel, band, radio) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                [
                    (scan_id, net.display_ssid, net.bssid, net.auth, net.encryption,
                     net.signal, net.channel, net.band, net.radio)
                    for net in scan.networks
                ],
            )
            conn.executemany(
                "INSERT INTO findings (scan_id, rule_id, severity, ssid, bssid, evidence) "
                "VALUES (?,?,?,?,?,?)",
                [
                    (scan_id, item.rule_id, item.severity, item.ssid, item.bssid,
                     " | ".join(item.evidence))
                    for item in findings
                ],
            )
        return scan_id

    def list_scans(self, limit=100):
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, ts, source, adapter, network_count, finding_count FROM scans "
                "ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]

    def scan_detail(self, scan_id):
        with self._connect() as conn:
            networks = [dict(row) for row in conn.execute(
                "SELECT * FROM access_points WHERE scan_id=? ORDER BY ssid", (scan_id,))]
            findings = [dict(row) for row in conn.execute(
                "SELECT * FROM findings WHERE scan_id=? ORDER BY severity", (scan_id,))]
        return networks, findings

    def log_event(self, kind, ssid="", bssid="", detail=""):
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO monitor_events (ts, kind, ssid, bssid, detail) VALUES (?,?,?,?,?)",
                (now_iso(), kind, ssid, bssid, detail),
            )

    def list_events(self, limit=200):
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT ts, kind, ssid, bssid, detail FROM monitor_events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_setting(self, key, default=""):
        with self._connect() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return row["value"] if row else default

    def set_setting(self, key, value):
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO settings (key, value) VALUES (?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value))
            )

    def counts(self):
        with self._connect() as conn:
            scans = conn.execute("SELECT COUNT(*) AS c FROM scans").fetchone()["c"]
            findings = conn.execute("SELECT COUNT(*) AS c FROM findings").fetchone()["c"]
            events = conn.execute("SELECT COUNT(*) AS c FROM monitor_events").fetchone()["c"]
        return {"scans": scans, "findings": findings, "events": events}


# ------------------------------------------------------------ monitoring
class MonitorEngine:
    """Re-scans on a timer and records what actually changed."""

    def __init__(self, storage, interval=30, on_cycle=None):
        self.storage = storage
        self.interval = max(5, int(interval))
        self.on_cycle = on_cycle
        self._stop = threading.Event()
        self._thread = None
        self.previous = None
        self.cycles = 0

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="abu-monitor", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()

    @property
    def running(self):
        return bool(self._thread and self._thread.is_alive() and not self._stop.is_set())

    def _run(self):
        engine = DiscoveryEngine()
        while not self._stop.is_set():
            scan = engine.scan_live()
            events = []
            if scan.ok:
                events = self.diff(self.previous, scan)
                self.previous = scan
                for event in events:
                    self.storage.log_event(
                        event["kind"], event.get("ssid", ""), event.get("bssid", ""),
                        event.get("detail", ""),
                    )
                try:
                    findings = AssessmentEngine().assess(scan.networks)
                    self.storage.save_scan(scan, findings)
                except Exception:
                    traceback.print_exc()
            self.cycles += 1
            if self.on_cycle:
                try:
                    self.on_cycle(events, scan, "")
                except Exception:
                    traceback.print_exc()
            if self._stop.wait(self.interval):
                break

    def diff(self, previous, current):
        events = []
        if previous is None:
            events.append({
                "kind": "baseline",
                "detail": "%d access points in the first cycle" % len(current.networks),
            })
            return events
        old = {(n.bssid or n.ssid): n for n in previous.networks}
        new = {(n.bssid or n.ssid): n for n in current.networks}
        for key, net in new.items():
            if key not in old:
                events.append({
                    "kind": "ap_appeared",
                    "ssid": net.display_ssid,
                    "bssid": net.bssid,
                    "detail": "new access point, channel %s, signal %s%%"
                    % (net.channel, net.signal if net.signal is not None else "?"),
                })
            else:
                before = old[key]
                if before.signal is not None and net.signal is not None:
                    if abs(net.signal - before.signal) >= 15:
                        events.append({
                            "kind": "signal_change",
                            "ssid": net.display_ssid,
                            "bssid": net.bssid,
                            "detail": "signal %s%% -> %s%%" % (before.signal, net.signal),
                        })
                if (before.auth or "") != (net.auth or "") or (
                    before.encryption or ""
                ) != (net.encryption or ""):
                    events.append({
                        "kind": "security_change",
                        "ssid": net.display_ssid,
                        "bssid": net.bssid,
                        "detail": "%s/%s -> %s/%s"
                        % (before.auth, before.encryption, net.auth, net.encryption),
                    })
        for key, net in old.items():
            if key not in new:
                events.append({
                    "kind": "ap_gone",
                    "ssid": net.display_ssid,
                    "bssid": net.bssid,
                    "detail": "no longer visible",
                })
        return events


# ---------------------------------------------------------------- report
def _esc(value):
    import html as _html

    return _html.escape(str(value if value is not None else ""))


def _table(headers, rows, extra_class=""):
    head = "".join("<th>%s</th>" % _esc(h) for h in headers)
    body = ""
    for row in rows:
        body += "<tr>" + "".join("<td>%s</td>" % _esc(cell) for cell in row) + "</tr>"
    if not rows:
        body = '<tr><td colspan="%d" class="empty">-</td></tr>' % len(headers)
    return '<table class="%s"><thead><tr>%s</tr></thead><tbody>%s</tbody></table>' % (
        extra_class, head, body
    )


REPORT_CSS = """
:root { color-scheme: dark; }
body { margin:0; background:#17091f; color:#f6ecd9;
  font-family:"Segoe UI","Noto Naskh Arabic",Tahoma,sans-serif; line-height:1.6; }
.wrap { max-width:1080px; margin:0 auto; padding:32px 24px 64px; }
header { border-bottom:2px solid #d8ff3e; padding-bottom:16px; margin-bottom:24px; }
h1 { margin:0 0 4px; font-size:28px; letter-spacing:.5px; }
h1 span { color:#d8ff3e; }
h2 { font-size:20px; margin:32px 0 10px; padding-bottom:6px; border-bottom:1px solid #3d1f4a; }
h3 { font-size:16px; margin:16px 0 6px; }
.meta { color:#b58cc0; font-size:13px; }
.chips { display:flex; gap:10px; flex-wrap:wrap; margin:16px 0 4px; }
.chip { padding:6px 12px; border-radius:6px; background:#22102c; border:1px solid #3d1f4a;
  font-size:13px; }
table { width:100%; border-collapse:collapse; margin:10px 0 6px; font-size:13px; }
th, td { text-align:start; padding:7px 9px; border-bottom:1px solid #3d1f4a; vertical-align:top;
  unicode-bidi: plaintext; }
th { background:#22102c; color:#d8ff3e; font-weight:600; }
td.empty { color:#8a6b96; text-align:center; }
.card { background:#22102c; border:1px solid #3d1f4a; border-left-width:5px; border-radius:8px;
  padding:14px 16px; margin:12px 0; }
.card h3 { margin-top:0; }
.card .why, .card .fix { font-size:14px; margin:6px 0; }
.card .label { color:#b58cc0; font-size:12px; letter-spacing:.4px; }
ul.evidence { margin:6px 0; padding-inline-start:20px; font-family:Consolas,monospace;
  font-size:12.5px; color:#e8dcc8; }
ul.evidence li { unicode-bidi: plaintext; }
.sev-critical { border-left-color:#ff3860; } .sev-high { border-left-color:#ff8a3d; }
.sev-medium { border-left-color:#ffd23f; } .sev-low { border-left-color:#57d9ff; }
.sev-info { border-left-color:#b58cc0; }
.badge { font-size:11px; padding:2px 8px; border-radius:10px; background:#3d1f4a; color:#f6ecd9; }
.rtl { direction:rtl; text-align:right; }
.notice { background:#22102c; border:1px solid #d8ff3e; border-radius:8px; padding:14px 16px;
  font-size:13px; color:#e8f5c8; margin-top:32px; }
footer { margin-top:36px; color:#8a6b96; font-size:12px; border-top:1px solid #3d1f4a;
  padding-top:12px; }
"""


class ReportEngine:
    """One standalone HTML file, Arabic and English, no external assets."""

    def build(self, scan=None, findings=None, localnet=None, events=None, pcap=None):
        findings = findings or []
        nets = scan.networks if scan else []
        source_line = scan.source_label if scan else "-"
        counts = {sev: 0 for sev in SEVERITY_ORDER}
        for item in findings:
            counts[item.severity] = counts.get(item.severity, 0) + 1
        out = []
        out.append(
            '<!DOCTYPE html><html lang="ar"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            "<title>%s %s</title><style>%s</style></head><body><div class=\"wrap\">"
            % (_esc(APP_NAME), _esc(APP_VERSION), REPORT_CSS)
        )
        out.append(
            "<header><h1>ABU EL-FOTOUH <span>WiFi Security Suite</span></h1>"
            '<div class="meta">%s &middot; %s &middot; %s</div></header>'
            % (_esc(T("app.tagline")), _esc(APP_VERSION), _esc(now_iso()))
        )
        chips = (
            '<div class="chip">%s: <b>%s</b></div>'
            '<div class="chip">%s: <b>%s</b></div>'
            '<div class="chip">%s: <b>%d</b></div>'
            '<div class="chip">%s: <b>%d</b></div>'
            % (
                _esc(T("lbl.source")), _esc(source_line),
                _esc(T("lbl.adapter")), _esc((scan.adapter if scan else "") or "-"),
                _esc(T("lbl.networks")), len(nets),
                _esc(T("lbl.findings")), len(findings),
            )
        )
        for sev in ("critical", "high", "medium", "low", "info"):
            chips += '<div class="chip" style="border-color:%s">%s: <b>%d</b></div>' % (
                SEVERITY_COLORS[sev], _esc(sev_label(sev)), counts.get(sev, 0)
            )
        out.append('<div class="chips">%s</div>' % chips)

        out.append('<div class="rtl"><h2>الملخص</h2><p>')
        out.append(
            "%s: %s. %s: %d. %s: %d."
            % (
                _esc(T("lbl.source")), _esc(source_line),
                _esc(T("lbl.networks")), len(nets),
                _esc(T("lbl.findings")), len(findings),
            )
        )
        out.append("</p><h2>الشبكات المرصودة</h2>")
        rows = [
            (
                net.display_ssid, net.bssid or "-", net.auth or "-", net.encryption or "-",
                net.signal_text,
                net.channel if net.channel is not None else "-",
                (net.band or "-") + (" (مستنتج من القناة)" if net.band_source == "derived" else ""),
            )
            for net in nets
        ]
        out.append(_table(["اسم الشبكة", "BSSID", "المصادقة", "التشفير", "الإشارة", "القناة", "التردد"], rows))
        out.append("<h2>الملاحظات الأمنية</h2>")
        if not findings:
            out.append("<p>%s</p>" % _esc(T("msg.no_findings")))
        for item in findings:
            out.append(
                '<div class="card sev-%s"><h3>%s <span class="badge">%s</span></h3>'
                '<div class="label">%s</div><ul class="evidence">%s</ul>'
                '<div class="why">%s</div><div class="fix"><b>%s:</b> %s</div></div>'
                % (
                    _esc(item.severity), _esc(item.title), _esc(sev_label(item.severity)),
                    _esc(item.ssid),
                    "".join("<li>%s</li>" % _esc(line) for line in item.evidence),
                    _esc(item.why), _esc(T("lbl.fix")), _esc(item.fix),
                )
            )
        out.append("</div>")

        out.append("<h2>Summary (English)</h2>")
        out.append("<p>Source: %s. Networks: %d. Findings: %d.</p>" % (_esc(source_line), len(nets), len(findings)))
        if not findings:
            out.append("<p>%s</p>" % _esc(TEXTS["en"]["msg.no_findings"]))
        for item in findings:
            out.append(
                '<div class="card sev-%s"><h3>%s <span class="badge">%s</span></h3>'
                '<div class="label">%s</div><ul class="evidence">%s</ul>'
                '<div class="why">%s</div><div class="fix"><b>Fix:</b> %s</div></div>'
                % (
                    _esc(item.severity), _esc(TEXTS["en"]["f.%s.title" % item.rule_id]),
                    _esc(sev_label(item.severity)), _esc(item.ssid),
                    "".join("<li>%s</li>" % _esc(line) for line in item.evidence),
                    _esc(TEXTS["en"]["f.%s.why" % item.rule_id]),
                    _esc(TEXTS["en"]["f.%s.fix" % item.rule_id]),
                )
            )

        if localnet and localnet.interfaces:
            out.append("<h2>Local network / الشبكة المحلية</h2>")
            out.append(_table(
                ["Interface", "IPv4", "Gateway", "DNS", "DHCP", "DHCP server", "MAC"],
                [
                    (i.name, ", ".join(i.ipv4) or "-", ", ".join(i.gateway) or "-",
                     ", ".join(i.dns) or "-", i.dhcp_enabled or "-", i.dhcp_server or "-",
                     i.mac or "-")
                    for i in localnet.interfaces
                ],
            ))
            devices = [e for e in localnet.arp if not e.system]
            if devices:
                out.append("<h3>Devices (ARP) / الأجهزة</h3>")
                out.append(_table(["IP", "MAC", "Type"], [(e.ip, e.mac, e.kind or "-") for e in devices]))

        if events:
            out.append("<h2>Monitor events / أحداث المراقبة</h2>")
            out.append(_table(
                ["Time", "Event", "SSID", "BSSID", "Detail"],
                [(e.get("ts", ""), e.get("kind", ""), e.get("ssid", ""), e.get("bssid", ""),
                  e.get("detail", "")) for e in events[:200]],
            ))

        if pcap is not None:
            out.append("<h2>Capture analysis / تحليل الحزم</h2>")
            out.append(_table(["Field", "Value"], [
                ("File", pcap.path), ("Format", pcap.fmt), ("Link type", pcap.linktype_name),
                ("Packets", pcap.packet_count), ("Bytes", pcap.bytes_total),
                ("Duration (s)", "%.2f" % pcap.duration),
            ]))
            out.append(_table(["Protocol", "Packets"],
                              sorted(pcap.protocols.items(), key=lambda kv: kv[1], reverse=True)))
            if pcap.dns_queries:
                out.append(_table(["DNS query", "Count"], pcap.dns_queries.most_common(50)))
            if pcap.dhcp_events:
                out.append(_table(
                    ["DHCP", "MAC", "Hostname", "Requested", "Server"],
                    [(e.get("type") or "", e.get("mac") or "", e.get("hostname") or "",
                      e.get("requested") or "", e.get("server") or "")
                     for e in pcap.dhcp_events[:100]],
                ))
            if pcap.notes:
                out.append('<ul class="evidence">%s</ul>' % "".join(
                    "<li>%s</li>" % _esc(n) for n in pcap.notes))

        out.append('<div class="notice"><b>%s</b><br>%s</div>'
                   % (_esc(T("msg.permission_title")), _esc(T("msg.permission_body"))))
        out.append("<footer>%s %s &middot; build %s &middot; report generated %s</footer>"
                   % (_esc(APP_NAME), _esc(APP_VERSION), _esc(APP_BUILD), _esc(now_iso())))
        out.append("</div></body></html>")
        return "".join(out)

    def save(self, path, **kwargs):
        html = self.build(**kwargs)
        folder = os.path.dirname(os.path.abspath(path))
        if folder:
            os.makedirs(folder, exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(html)
        return path


# ------------------------------------------------------------------- GUI
try:  # the engines above must stay importable on a machine with no Tk
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox

    TK_AVAILABLE = True
except Exception:  # noqa: BLE001
    tk = None
    ttk = None
    filedialog = None
    messagebox = None
    TK_AVAILABLE = False

class GrimText(tk.Text if TK_AVAILABLE else object):
    """A Text widget that shapes Arabic on the way in, so callers stay simple."""

    def insert(self, index, chars, *args):
        if isinstance(chars, str):
            chars = rtl(chars)
        return super().insert(index, chars, *args)


class GrimTree(ttk.Treeview if TK_AVAILABLE else object):
    """A Treeview that shapes cell text and keeps the raw values for sorting."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.raw_values = {}

    def insert(self, parent, index, iid=None, **kwargs):
        values = kwargs.get("values")
        if values is not None:
            raw = list(values)
            kwargs["values"] = [rtl(v) if isinstance(v, str) else v for v in raw]
            if iid is None:
                iid = super().insert(parent, index, **kwargs)
                self.raw_values[iid] = raw
                return iid
            self.raw_values[iid] = raw
        return super().insert(parent, index, iid, **kwargs)


COL = {
    "bg": "#17091f",
    "panel": "#22102c",
    "panel2": "#120616",
    "line": "#3d1f4a",
    "fg": "#f6ecd9",
    "muted": "#b58cc0",
    "accent": "#d8ff3e",
    "accent2": "#ff2e88",
    "warn": "#ffb703",
    "crit": "#ff3860",
    "input": "#1c0d24",
}
FONT = ("Segoe UI", 10) if is_windows() else ("DejaVu Sans", 10)
FONT_B = ("Bahnschrift SemiBold", 10) if is_windows() else ("DejaVu Sans", 10, "bold")
FONT_H = ("Bahnschrift SemiBold", 20) if is_windows() else ("DejaVu Sans", 20, "bold")
FONT_DISP = ("Bahnschrift SemiCondensed", 26) if is_windows() else ("DejaVu Sans", 22, "bold")
FONT_NUM = ("Bahnschrift SemiBold", 15) if is_windows() else ("DejaVu Sans", 15, "bold")
FONT_MONO = ("Consolas", 9) if is_windows() else ("DejaVu Sans Mono", 9)
AR_DIGITS = "\u0660\u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668\u0669"


def arabic_numeral(number):
    """2 -> ٠٢ in Arabic mode, 02 otherwise."""
    text = "%02d" % number
    if LANG != "ar":
        return text
    return "".join(AR_DIGITS[int(ch)] for ch in text)


class InkButton(tk.Canvas if TK_AVAILABLE else object):
    """Skewed ink-block button, so the shell carries no default Tk chrome."""

    def __init__(self, parent, text, command, primary=False, width=None,
                 height=34, font=None, bg=None):
        base = bg or COL["bg"]
        self._font = font or FONT_B
        guess = 26 + len(text) * (9 if LANG != "ar" else 8)
        size = width or max(104, min(300, guess))
        super().__init__(parent, width=size, height=height, bg=base,
                         highlightthickness=0, bd=0, cursor="hand2")
        self._command = command
        self._primary = primary
        self._size = (size, height)
        self._label = text
        self._paint(False)
        self.bind("<Button-1>", self._click)
        self.bind("<Enter>", lambda _e: self._paint(True))
        self.bind("<Leave>", lambda _e: self._paint(False))

    def _points(self, hover):
        width, height = self._size
        cut = 9
        if LANG == "ar":
            return [cut, 1, width - 1, 1, width - 1 - cut, height - 1, 1, height - 1]
        return [1, 1, width - 1 - cut, 1, width - 1, height - 1, cut, height - 1]

    def _paint(self, hover):
        self.delete("all")
        width, height = self._size
        if self._primary:
            fill = COL["accent2"] if hover else COL["accent"]
            ink = "#1a0716"
            outline = COL["accent"]
        else:
            fill = COL["line"] if hover else COL["input"]
            ink = COL["accent"] if hover else COL["fg"]
            outline = COL["accent"] if hover else COL["line"]
        self.create_polygon(self._points(hover), fill=fill, outline=outline, width=1)
        self.create_text(width / 2, height / 2 + 1, text=self._label, fill=ink, font=self._font)

    def _click(self, _event):
        if self._command:
            self._command()


NAV_ITEMS = [
    ("dash", "nav.dash"),
    ("adapter", "nav.adapter"),
    ("discovery", "nav.discovery"),
    ("assessment", "nav.assessment"),
    ("localnet", "nav.localnet"),
    ("pcap", "nav.pcap"),
    ("monitor", "nav.monitor"),
    ("history", "nav.history"),
    ("report", "nav.report"),
    ("settings", "nav.settings"),
    ("about", "nav.about"),
]


class GrimApp(object):
    """Dark single-window shell with eleven sections, one per job."""

    def __init__(self, root, options=None):
        self.root = root
        self.options = options or {}
        global LANG, ARABIC_SHAPING
        self.storage = Storage(self.options.get("db_path"))
        LANG = self.options.get("lang") or self.storage.get_setting("lang", "ar")
        ARABIC_SHAPING = self.storage.get_setting("arabic_shape", "on") != "off"
        self.state = {
            "adapters": [],
            "adapter_notes": [],
            "scan": None,
            "findings": [],
            "localnet": None,
            "pcap": None,
            "events": [],
            "report_path": "",
            "busy": False,
        }
        self.monitor = None
        self.uiq = queue.Queue()
        self.frames = {}
        self.nav_buttons = {}
        self.current = None
        self._sort_state = {}
        self._build_chrome()
        self.root.after(120, self._pump)
        self.show(self.options.get("section") or "dash")
        self.refresh_adapters(silent=True)
        if not self.storage.get_setting("notice_accepted", ""):
            self.root.after(400, self.show_notice)
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    # -- chrome -------------------------------------------------------
    def _build_chrome(self):
        self.root.configure(bg=COL["bg"])
        self.root.title("%s  %s  %s" % (APP_NAME, APP_SUB, APP_VERSION))
        self.root.geometry(self.options.get("geometry") or "1300x820")
        self.root.minsize(1060, 680)

        self.header = tk.Canvas(self.root, height=132, bg=COL["panel"],
                                highlightthickness=0, bd=0)
        self.header.pack(side="top", fill="x")
        self.header.bind("<Configure>", self._paint_header)

        body = tk.Frame(self.root, bg=COL["bg"])
        body.pack(side="top", fill="both", expand=True)
        self.nav = tk.Canvas(body, width=252, bg=COL["panel2"],
                             highlightthickness=0, bd=0)
        self.nav.pack(side="left", fill="y")
        self.content = tk.Frame(body, bg=COL["bg"])
        self.content.pack(side="left", fill="both", expand=True)

        status = tk.Frame(self.root, bg=COL["panel2"], height=26)
        status.pack(side="bottom", fill="x")
        status.pack_propagate(False)
        self.status_label = tk.Label(status, text=rtl(T("lbl.ready")), bg=COL["panel2"],
                                     fg=COL["muted"], font=FONT, anchor="e")
        self.status_label.pack(side="right", padx=14)
        self.clock_label = tk.Label(status, text="", bg=COL["panel2"], fg=COL["muted"],
                                    font=FONT_MONO)
        self.clock_label.pack(side="left", padx=14)
        self._tick()

        self.style = ttk.Style()
        try:
            self.style.theme_use("clam")
        except tk.TclError:
            pass
        self.style.configure("Grim.Treeview", background=COL["panel"],
                             fieldbackground=COL["panel"], foreground=COL["fg"],
                             rowheight=25, borderwidth=0, font=FONT)
        self.style.configure("Grim.Treeview.Heading", background=COL["panel2"],
                             foreground=COL["accent"], relief="flat", font=FONT_B)
        self.style.map("Grim.Treeview", background=[("selected", "#3a1145")])
        self.style.configure("Grim.Vertical.TScrollbar", background=COL["panel2"],
                             troughcolor=COL["panel2"], arrowcolor=COL["muted"])
        self._hover_key = None
        self._build_nav()

    def _paint_header(self, _event=None):
        canvas = self.header
        canvas.delete("all")
        width = canvas.winfo_width() or 1300
        height = 132
        for x in range(-40, 150, 12):
            canvas.create_line(x, height, x + 52, 0, fill=COL["line"], width=1)
        canvas.create_line(150, 0, 150, height, fill=COL["line"], width=1)
        canvas.create_line(0, height - 2, width, height - 2, fill=COL["accent"], width=2)
        canvas.create_line(0, height - 2, int(width * 0.34), height - 2,
                           fill=COL["accent2"], width=2)

        # stamped authorisation block, skewed like a rubber stamp
        stamp = [172, 26, 366, 20, 372, 64, 178, 70]
        canvas.create_polygon(stamp, outline=COL["accent2"], fill="", width=2)
        canvas.create_text(272, 45, text=rtl("للشبكات اللي بتملكها"), fill=COL["accent2"],
                           font=FONT_B)

        canvas.create_rectangle(172, 92, 228, 116, outline=COL["line"], fill=COL["input"])
        canvas.create_text(200, 104, text="EN" if LANG == "ar" else "ع", fill=COL["accent"],
                           font=FONT_B, tags="langchip")
        canvas.tag_bind("langchip", "<Button-1>", lambda _e: self.toggle_lang())
        canvas.create_text(240, 104, text="v" + APP_VERSION, fill=COL["muted"],
                           font=FONT_MONO, anchor="w")

        anchor_x = width - 26 if LANG == "ar" else 176
        anchor = "ne" if LANG == "ar" else "nw"
        if LANG == "ar":
            canvas.create_text(anchor_x, 50, text=rtl("أبو الفتوح"), fill=COL["accent"],
                               font=FONT_DISP, anchor=anchor)
            canvas.create_text(anchor_x, 92, text="A B U   E L - F O T O U H",
                               fill=COL["accent2"], font=FONT_B, anchor=anchor)
            canvas.create_text(anchor_x, 114, text=rtl(T("app.tagline")),
                               fill=COL["muted"], font=FONT, anchor=anchor)
        else:
            canvas.create_text(anchor_x, 50, text="A B U   E L - F O T O U H",
                               fill=COL["accent"], font=FONT_DISP, anchor=anchor)
            canvas.create_text(anchor_x, 92, text="أبو الفتوح", fill=COL["accent2"],
                               font=FONT_B, anchor=anchor)
            canvas.create_text(anchor_x, 114, text=T("app.tagline"), fill=COL["muted"],
                               font=FONT, anchor=anchor)
    def _build_nav(self):
        canvas = self.nav
        canvas.delete("all")
        self.nav_items = {}
        y = 22
        for index, (key, label) in enumerate(NAV_ITEMS, start=1):
            tag = "nav_%s" % key
            number = arabic_numeral(index)
            rect = canvas.create_rectangle(0, y, 252, y + 44, fill=COL["panel2"],
                                           outline="", tags=(tag,))
            if LANG == "ar":
                wedge = [252, y, 240, y, 252, y + 44, 252, y + 44]
            else:
                wedge = [0, y, 12, y, 0, y + 44, 0, y + 44]
            stripe = canvas.create_polygon(wedge, fill=COL["panel2"], outline="", tags=(tag,))
            num = canvas.create_text(214 if LANG == "ar" else 34, y + 23, text=number,
                                     fill=COL["muted"], font=FONT_NUM, tags=(tag,))
            text = canvas.create_text(186 if LANG == "ar" else 62, y + 23,
                                      text=rtl(T(label)), fill=COL["fg"], font=FONT_B,
                                      anchor="e" if LANG == "ar" else "w", tags=(tag,))
            canvas.tag_bind(tag, "<Button-1>", lambda _e, k=key: self.show(k))
            canvas.tag_bind(tag, "<Enter>", lambda _e, k=key: self._nav_hover(k, True))
            canvas.tag_bind(tag, "<Leave>", lambda _e, k=key: self._nav_hover(k, False))
            self.nav_items[key] = {"rect": rect, "stripe": stripe, "num": num, "text": text}
            y += 46

    def _nav_hover(self, key, inside):
        if inside:
            self._hover_key = key
        elif self._hover_key == key:
            self._hover_key = None
        self._paint_nav(self.current)

    def _paint_nav(self, active):
        if not getattr(self, "nav_items", None):
            return
        for key, items in self.nav_items.items():
            is_active = key == active
            is_hover = key == getattr(self, "_hover_key", None)
            self.nav.itemconfigure(
                items["rect"],
                fill=COL["panel"] if is_active else (COL["line"] if is_hover else COL["panel2"]))
            self.nav.itemconfigure(
                items["stripe"],
                fill=COL["accent"] if is_active else (COL["accent2"] if is_hover else COL["panel2"]))
            self.nav.itemconfigure(items["num"],
                                   fill=COL["accent2"] if is_active else COL["muted"])
            self.nav.itemconfigure(items["text"],
                                   fill=COL["accent"] if is_active else COL["fg"])
    def toggle_lang(self):
        global LANG
        LANG = "en" if LANG == "ar" else "ar"
        self.storage.set_setting("lang", LANG)
        self.lang_btn.configure(text="EN" if LANG == "ar" else "ع")
        for key in list(self.frames):
            self.frames.pop(key).destroy()
        self._build_nav()
        self._paint_header()
        current = self.current or "dash"
        self.current = None
        self.show(current)
        self.set_status(T("lbl.ready"))

    def _tick(self):
        self.clock_label.configure(text=time.strftime("%Y-%m-%d  %H:%M:%S"))
        self.root.after(1000, self._tick)

    def set_status(self, text, level="info"):
        colour = {"info": COL["muted"], "ok": COL["accent"], "warn": COL["warn"], "err": COL["crit"]}.get(
            level, COL["muted"]
        )
        self.status_label.configure(text=rtl(text), fg=colour)

    # -- threading ----------------------------------------------------
    def run_bg(self, work, done, label=""):
        if self.state["busy"]:
            self.set_status(T("lbl.status") + ": busy", "warn")
            return
        self.state["busy"] = True
        if label:
            self.set_status(label)

        def _run():
            try:
                result = work()
                self.uiq.put((done, result, None))
            except Exception as exc:  # noqa: BLE001 - surfaced in the UI
                self.uiq.put((done, None, exc))

        threading.Thread(target=_run, daemon=True, name="grim-worker").start()

    def _pump(self):
        try:
            while True:
                done, result, error = self.uiq.get_nowait()
                self.state["busy"] = False
                try:
                    done(result, error)
                except Exception:  # noqa: BLE001
                    traceback.print_exc()
        except queue.Empty:
            pass
        self.root.after(120, self._pump)

    # -- widget helpers -----------------------------------------------
    def label(self, parent, text, fg=None, font=None, **kw):
        return tk.Label(
            parent,
            text=rtl(text) if kw.pop("translate", True) else text,
            bg=kw.pop("bg", COL["bg"]),
            fg=fg or COL["fg"],
            font=font or FONT,
            anchor=kw.pop("anchor", "e" if LANG == "ar" else "w"),
            justify=kw.pop("justify", "right" if LANG == "ar" else "left"),
            **kw
        )

    def button(self, parent, key, command, primary=False, **kw):
        return InkButton(parent, rtl(T(key)), command, primary=primary, **kw)
    def card(self, parent, title_key=None, **kw):
        outer = tk.Frame(parent, bg=COL["panel"], highlightbackground=COL["line"], highlightthickness=1)
        if title_key:
            tk.Label(
                outer,
                text=rtl(T(title_key)),
                bg=COL["panel"],
                fg=COL["muted"],
                font=FONT_B,
                anchor="e" if LANG == "ar" else "w",
            ).pack(fill="x", padx=14, pady=(10, 4))
        return outer

    def text_box(self, parent, height=10, **kw):
        frame = tk.Frame(parent, bg=COL["panel"])
        widget = GrimText(
            frame,
            height=height,
            bg=COL["input"],
            fg=COL["fg"],
            font=FONT_MONO,
            relief="flat",
            wrap="word",
            padx=10,
            pady=8,
            insertbackground=COL["accent"],
            highlightthickness=0,
            **kw
        )
        scroll = ttk.Scrollbar(frame, orient="vertical", command=widget.yview)
        widget.configure(yscrollcommand=scroll.set)
        widget.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        widget.tag_configure("h", foreground=COL["accent"], font=FONT_B)
        widget.tag_configure("muted", foreground=COL["muted"])
        widget.tag_configure("warn", foreground=COL["warn"])
        widget.tag_configure("err", foreground=COL["crit"])
        return frame, widget

    def make_table(self, parent, columns, height=14, **kw):
        frame = tk.Frame(parent, bg=COL["panel"])
        tree = GrimTree(
            frame,
            columns=[c[0] for c in columns],
            show="headings",
            height=height,
            style="Grim.Treeview",
            **kw
        )
        widths = {c[0]: (c[2] if len(c) > 2 else 140) for c in columns}
        for col in columns:
            tree.heading(
                col[0],
                text=rtl(T(col[1])),
                anchor="e" if LANG == "ar" else "w",
                command=lambda c=col[0]: self._sort_tree(tree, c),
            )
            tree.column(
                col[0],
                width=widths[col[0]],
                anchor="e" if LANG == "ar" else "w",
                stretch=True,
            )
        scroll = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        tree.tag_configure("critical", foreground=COL["crit"])
        tree.tag_configure("high", foreground="#ff8a4c")
        tree.tag_configure("medium", foreground=COL["warn"])
        tree.tag_configure("low", foreground=COL["accent2"])
        tree.tag_configure("info", foreground=COL["muted"])
        return frame, tree

    def _sort_tree(self, tree, column):
        reverse = self._sort_state.get((str(tree), column), False)
        self._sort_state[(str(tree), column)] = not reverse
        raw = getattr(tree, "raw_values", {})
        columns = list(tree["columns"])
        position = columns.index(column) if column in columns else 0
        rows = []
        for item in tree.get_children(""):
            stored = raw.get(item)
            value = str(stored[position]) if stored and position < len(stored) else tree.set(item, column)
            rows.append((value, item))

        def key(pair):
            value = pair[0]
            number = safe_float(value.replace("%", ""))
            return (0, number) if number is not None else (1, value.lower())

        rows.sort(key=key, reverse=reverse)
        for index, (_value, item) in enumerate(rows):
            tree.move(item, "", index)

    # -- section plumbing ---------------------------------------------
    def section(self, key, title_key):
        frame = tk.Frame(self.content, bg=COL["bg"])
        frame.place(relx=0, rely=0, relwidth=1, relheight=1)
        head = tk.Frame(frame, bg=COL["bg"])
        head.pack(fill="x", padx=22, pady=(14, 2))
        names = [name for name, _ in NAV_ITEMS]
        index = names.index(key) + 1 if key in names else 0
        side = "right" if LANG == "ar" else "left"
        tk.Label(head, text=arabic_numeral(index), bg=COL["bg"], fg=COL["accent2"],
                 font=FONT_NUM).pack(side=side, padx=(0, 12))
        tk.Label(head, text=rtl(T(title_key)), bg=COL["bg"], fg=COL["fg"], font=FONT_H,
                 anchor="e" if LANG == "ar" else "w").pack(side=side)
        rule = tk.Frame(frame, bg=COL["accent"], height=2, width=190)
        rule.pack(anchor="e" if LANG == "ar" else "w", padx=22, pady=(2, 0))
        spacer = tk.Frame(frame, bg=COL["line"], height=1)
        spacer.pack(fill="x", padx=22)
        body = tk.Frame(frame, bg=COL["bg"])
        body.pack(fill="both", expand=True, padx=22, pady=(10, 14))
        self.frames[key] = frame
        return body
    def show(self, key):
        if key not in self.frames:
            builder = getattr(self, "_build_" + key, None)
            if builder is None:
                return
            builder()
        if self.current and self.current in self.frames:
            pass
        for name, frame in self.frames.items():
            if name == key:
                frame.lift()
        self.current = key
        self._paint_nav(key)

    def show_notice(self):
        global LANG
        win = tk.Toplevel(self.root)
        win.title(rtl(T("msg.permission_title")))
        win.configure(bg=COL["panel"])
        win.geometry("620x330")
        win.transient(self.root)
        tk.Label(
            win,
            text=rtl(T("msg.permission_title")),
            bg=COL["panel"],
            fg=COL["accent"],
            font=FONT_H,
        ).pack(pady=(20, 8))
        tk.Label(
            win,
            text=rtl(T("msg.permission_body")),
            bg=COL["panel"],
            fg=COL["fg"],
            font=FONT,
            wraplength=560,
            justify="right" if LANG == "ar" else "left",
        ).pack(padx=24, pady=8)
        tk.Label(
            win,
            text=rtl(T("msg.monitor_win") if is_windows() else T("msg.unsupported_platform")),
            bg=COL["panel"],
            fg=COL["muted"],
            font=FONT,
            wraplength=560,
            justify="right" if LANG == "ar" else "left",
        ).pack(padx=24, pady=8)

        def accept():
            self.storage.set_setting("notice_accepted", "yes")
            win.destroy()
            self.set_status(T("lbl.ready"), "ok")

        self.button(win, "btn.accept", accept, primary=True).pack(pady=16)

    def refresh_adapters(self, silent=False):
        def work():
            return AdapterEngine().detect()

        def done(result, error):
            if error is not None:
                self.set_status(T("msg.scan_failed", e=str(error)), "err")
                return
            adapters, notes = result
            self.state["adapters"] = adapters
            self.state["adapter_notes"] = notes
            if not silent:
                self.set_status(T("lbl.ready"), "ok")
            if self.current in ("dash", "adapter"):
                self.rebuild(self.current)

        self.run_bg(work, done, T("msg.scanning") if not silent else "")

    def rebuild(self, key):
        if key in self.frames:
            self.frames.pop(key).destroy()
        if self.current == key:
            self.show(key)

    # -- 1. dashboard -------------------------------------------------
    def _build_dash(self):
        body = self.section("dash", "nav.dash")
        scan = self.state["scan"]
        findings = self.state["findings"]
        counts = self.storage.counts()
        grid = tk.Frame(body, bg=COL["bg"])
        grid.pack(fill="x", pady=(4, 12))
        cards = [
            (T("lbl.adapter"), str(len(self.state["adapters"])), COL["accent2"]),
            (T("lbl.networks"), str(len(scan.networks) if scan else 0), COL["fg"]),
            (T("lbl.findings"), str(len(findings)), COL["warn"]),
            (T("lbl.scans"), str(counts["scans"]), COL["muted"]),
            (T("lbl.events"), str(counts["events"]), COL["muted"]),
        ]
        for index, (title, value, colour) in enumerate(cards):
            box = tk.Frame(grid, bg=COL["panel"], highlightbackground=COL["line"], highlightthickness=1)
            box.grid(row=0, column=index, sticky="nsew", padx=(0, 10))
            grid.columnconfigure(index, weight=1)
            tk.Label(box, text=value, bg=COL["panel"], fg=colour, font=FONT_H).pack(
                anchor="e" if LANG == "ar" else "w", padx=14, pady=(10, 0)
            )
            tk.Label(
                box,
                text=rtl(title),
                bg=COL["panel"],
                fg=COL["muted"],
                font=FONT,
            ).pack(anchor="e" if LANG == "ar" else "w", padx=14, pady=(0, 10))

        actions = tk.Frame(body, bg=COL["bg"])
        actions.pack(fill="x", pady=6)
        self.button(actions, "btn.scan", self.start_scan, primary=True).pack(
            side="right" if LANG == "ar" else "left", padx=(0, 8)
        )
        self.button(actions, "btn.load_netsh", self.load_netsh_file).pack(
            side="right" if LANG == "ar" else "left", padx=8
        )
        self.button(actions, "btn.export", self.export_report).pack(
            side="right" if LANG == "ar" else "left", padx=8
        )

        source = self.state["scan"]
        info = self.card(body, "lbl.source")
        info.pack(fill="x", pady=(10, 8))
        text = T("msg.no_data")
        if source:
            text = "%s: %s  |  %s: %s  |  %s" % (
                T("lbl.source"),
                source.source_label,
                T("lbl.adapter"),
                source.adapter or "-",
                source.ts,
            )
        tk.Label(
            info,
            text=rtl(text),
            bg=COL["panel"],
            fg=COL["fg"],
            font=FONT,
            anchor="e" if LANG == "ar" else "w",
            justify="right" if LANG == "ar" else "left",
            wraplength=980,
        ).pack(fill="x", padx=14, pady=(0, 12))

        sev = tk.Frame(body, bg=COL["bg"])
        sev.pack(fill="x", pady=(6, 0))
        for index, level in enumerate(("critical", "high", "medium", "low", "info")):
            amount = len([f for f in findings if f.severity == level])
            box = tk.Frame(sev, bg=COL["panel"], highlightbackground=SEVERITY_COLORS[level], highlightthickness=1)
            box.grid(row=0, column=index, sticky="nsew", padx=(0, 8))
            sev.columnconfigure(index, weight=1)
            tk.Label(box, text=str(amount), bg=COL["panel"], fg=SEVERITY_COLORS[level], font=FONT_H).pack(
                anchor="center", pady=(8, 0)
            )
            tk.Label(box, text=rtl(sev_label(level)), bg=COL["panel"], fg=COL["muted"], font=FONT).pack(
                anchor="center", pady=(0, 8)
            )

    # -- 2. adapter ---------------------------------------------------
    def _build_adapter(self):
        body = self.section("adapter", "nav.adapter")
        bar = tk.Frame(body, bg=COL["bg"])
        bar.pack(fill="x", pady=(0, 8))
        self.button(bar, "btn.refresh", lambda: self.refresh_adapters(), primary=True).pack(
            side="right" if LANG == "ar" else "left"
        )
        frame, tree = self.make_table(
            body,
            [
                ("name", "lbl.adapter", 150),
                ("desc", "lbl.driver", 230),
                ("state", "lbl.state", 120),
                ("bands", "lbl.bands", 240),
                ("monitor", "lbl.monitor_mode", 215),
            ],
            height=6,
        )
        frame.pack(fill="x", pady=(0, 10))
        for adapter in self.state["adapters"]:
            tree.insert(
                "",
                "end",
                values=(
                    adapter.name,
                    adapter.description or adapter.driver or "-",
                    adapter.state or "-",
                    ", ".join(adapter.bands) or "-",
                    T("lbl.no") if adapter.monitor == "no" else (adapter.monitor or "-"),
                ),
            )
        box, widget = self.text_box(body, height=12)
        box.pack(fill="both", expand=True)
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        if not self.state["adapters"]:
            widget.insert("end", T("msg.no_adapter") + "\n\n", "warn")
        for adapter in self.state["adapters"]:
            widget.insert("end", "%s\n" % (adapter.name or "?"), "h")
            rows = [
                (T("lbl.driver"), adapter.driver),
                (T("lbl.vendor"), adapter.vendor),
                (T("lbl.version"), adapter.driver_version),
                (T("lbl.mac"), adapter.mac),
                (T("lbl.state"), adapter.state),
                (T("lbl.standards"), ", ".join(adapter.standards)),
                (T("lbl.bands"), ", ".join(adapter.bands)),
                (T("lbl.monitor_mode"), T("lbl.no") if adapter.monitor == "no" else adapter.monitor),
            ]
            for label, value in rows:
                if value:
                    widget.insert("end", "  %s: %s\n" % (label, value))
            if adapter.bands_source:
                widget.insert("end", "  (%s)\n" % adapter.bands_source, "muted")
            for note in adapter.notes:
                widget.insert("end", "  - %s\n" % note, "muted")
            widget.insert("end", "\n")
        for note in self.state["adapter_notes"]:
            widget.insert("end", note + "\n", "warn")
        widget.configure(state="disabled")

    # -- 3. discovery -------------------------------------------------
    def _build_discovery(self):
        body = self.section("discovery", "nav.discovery")
        bar = tk.Frame(body, bg=COL["bg"])
        bar.pack(fill="x", pady=(0, 6))
        self.button(bar, "btn.scan", self.start_scan, primary=True).pack(
            side="right" if LANG == "ar" else "left", padx=(0, 6)
        )
        self.button(bar, "btn.load_netsh", self.load_netsh_file).pack(
            side="right" if LANG == "ar" else "left", padx=6
        )
        entry = tk.Entry(
            bar,
            bg=COL["input"],
            fg=COL["fg"],
            insertbackground=COL["accent"],
            relief="flat",
            font=FONT,
            width=24,
        )
        entry.pack(side="left" if LANG == "ar" else "right", padx=6)
        tk.Label(
            bar, text=rtl(T("lbl.filter")), bg=COL["bg"], fg=COL["muted"], font=FONT
        ).pack(side="left" if LANG == "ar" else "right", padx=4)
        self.filter_entry = entry

        scan = self.state["scan"]
        banner = tk.Frame(body, bg=COL["panel"], highlightbackground=COL["warn"], highlightthickness=1)
        banner.pack(fill="x", pady=(0, 8))
        banner_text = T("msg.no_data")
        banner_colour = COL["muted"]
        if scan:
            if scan.source == "offline":
                banner_text = T("msg.offline_banner", f=scan.source_label)
                banner_colour = COL["warn"]
            elif scan.error:
                banner_text = scan.error
                banner_colour = COL["crit"]
            else:
                banner_text = "%s: %s  |  %s" % (T("lbl.source"), scan.source_label, scan.ts)
                banner_colour = COL["fg"]
            if any(net.band_source == "derived" for net in scan.networks):
                banner_text += "  |  * = " + (
                    "التردد مستنتج من رقم القناة"
                    if LANG == "ar"
                    else "band derived from the channel number"
                )
            if scan.notes:
                banner_text += "\n" + "  /  ".join(scan.notes[:2])
        tk.Label(
            banner,
            text=rtl(banner_text),
            bg=COL["panel"],
            fg=banner_colour,
            font=FONT,
            anchor="e" if LANG == "ar" else "w",
            justify="right" if LANG == "ar" else "left",
            wraplength=1000,
        ).pack(fill="x", padx=12, pady=8)

        frame, tree = self.make_table(
            body,
            [
                ("ssid", "lbl.ssid", 200),
                ("bssid", "lbl.bssid", 155),
                ("auth", "lbl.auth", 175),
                ("enc", "lbl.enc", 95),
                ("signal", "lbl.signal", 85),
                ("channel", "lbl.channel", 85),
                ("band", "lbl.band", 125),
                ("radio", "lbl.radio", 115),
            ],
            height=12,
        )
        frame.pack(fill="both", expand=True)
        self.discovery_tree = tree
        self._fill_discovery(tree, scan.networks if scan else [])
        if entry is not None:
            entry.bind("<KeyRelease>", lambda _e: self._filter_discovery())

        chart = tk.Canvas(body, bg=COL["panel"], height=110, highlightthickness=0)
        chart.pack(fill="x", pady=(10, 0))
        self.channel_canvas = chart
        nets = scan.networks if scan else []
        chart.bind("<Configure>", lambda _event, c=chart, n=nets: self._draw_channels(c, n))
        self._draw_channels(chart, nets)

    def _fill_discovery(self, tree, networks):
        for item in tree.get_children(""):
            tree.delete(item)
        for net in networks:
            tag = "info"
            if not net.encryption or net.encryption.lower() in ("none", "wep"):
                tag = "critical"
            elif net.encryption.lower() == "tkip":
                tag = "high"
            tree.insert(
                "",
                "end",
                values=(
                    net.display_ssid,
                    net.bssid or "-",
                    net.auth or "-",
                    net.encryption or "-",
                    net.signal_text,
                    net.channel if net.channel is not None else "-",
                    (net.band or "-") + (" *" if net.band_source == "derived" else ""),
                    net.radio or "-",
                ),
                tags=(tag,),
            )

    def _filter_discovery(self):
        scan = self.state["scan"]
        if not scan or not hasattr(self, "filter_entry"):
            return
        needle = self.filter_entry.get().strip().lower()
        if not needle:
            self._fill_discovery(self.discovery_tree, scan.networks)
            return
        kept = [
            net
            for net in scan.networks
            if needle in net.ssid.lower()
            or needle in (net.bssid or "").lower()
            or needle in (net.auth or "").lower()
            or needle in str(net.channel or "")
        ]
        self._fill_discovery(self.discovery_tree, kept)

    def _draw_channels(self, canvas, networks):
        canvas.delete("all")
        counts = {}
        for net in networks:
            if net.channel is None:
                continue
            counts[net.channel] = counts.get(net.channel, 0) + 1
        width_now = canvas.winfo_width() or 900
        canvas.create_text(
            width_now - 12 if LANG == "ar" else 12,
            10,
            text=rtl(T("msg.channel_chart")),
            fill=COL["muted"],
            font=FONT,
            anchor="ne" if LANG == "ar" else "nw",
        )
        if not counts:
            return
        top = max(counts.values())
        width = max(1, canvas.winfo_width() or 900)
        bar_width = min(34, max(10, int(width / (len(counts) + 2))))
        x = 20
        for channel in sorted(counts):
            height = int((counts[channel] / float(top)) * 60)
            canvas.create_rectangle(
                x, 95 - height, x + bar_width, 95, fill=COL["accent"], outline=""
            )
            canvas.create_text(
                x + bar_width / 2, 100, text=str(channel), fill=COL["muted"], font=FONT_MONO
            )
            if counts[channel] > 1:
                canvas.create_text(
                    x + bar_width / 2, 88 - height, text=str(counts[channel]), fill=COL["fg"], font=FONT_MONO
                )
            x += bar_width + 12

    # -- 4. assessment ------------------------------------------------
    def _build_assessment(self):
        body = self.section("assessment", "nav.assessment")
        scan = self.state["scan"]
        findings = self.state["findings"]
        if not scan:
            self.label(body, T("msg.need_scan"), fg=COL["warn"]).pack(anchor="e" if LANG == "ar" else "w", pady=8)
        else:
            source_text = "%s: %s  |  %s" % (T("lbl.source"), scan.source_label, scan.ts)
            if scan.source == "offline":
                source_text = T("msg.offline_banner", f=scan.source_label) + "  |  " + scan.ts
            tk.Label(
                body,
                text=rtl(source_text),
                bg=COL["panel"],
                fg=COL["warn"] if scan.source == "offline" else COL["muted"],
                font=FONT,
                anchor="e" if LANG == "ar" else "w",
                justify="right" if LANG == "ar" else "left",
            ).pack(fill="x", pady=(0, 6), ipady=4)
        split = tk.Frame(body, bg=COL["bg"])
        split.pack(fill="both", expand=True)
        left = tk.Frame(split, bg=COL["bg"])
        left.pack(side="right" if LANG == "ar" else "left", fill="both", expand=True)
        frame, tree = self.make_table(
            left,
            [("sev", "lbl.severity", 90), ("title", "lbl.findings", 240), ("ssid", "lbl.ssid", 180)],
            height=14,
        )
        frame.pack(fill="both", expand=True)
        self.findings_tree = tree
        for index, item in enumerate(findings):
            tree.insert(
                "",
                "end",
                iid=str(index),
                values=(sev_label(item.severity), item.title, item.ssid),
                tags=(item.severity,),
            )
        right = tk.Frame(split, bg=COL["bg"], width=470)
        right.pack(side="left" if LANG == "ar" else "right", fill="y", padx=(10, 0))
        right.pack_propagate(False)
        box, widget = self.text_box(right, height=16)
        box.pack(fill="both", expand=True)
        self.detail_widget = widget
        if findings:
            tree.selection_set("0")
            self._show_finding_detail(findings[0])
        else:
            self._show_finding_detail(None)
        tree.bind("<<TreeviewSelect>>", lambda _e: self._on_finding_select())
        if not findings and scan:
            self.label(body, T("msg.no_findings"), fg=COL["muted"]).pack(anchor="e" if LANG == "ar" else "w", pady=6)

    def _on_finding_select(self):
        selection = self.findings_tree.selection()
        if not selection:
            return
        index = safe_int(selection[0], 0)
        findings = self.state["findings"]
        if 0 <= index < len(findings):
            self._show_finding_detail(findings[index])

    def _show_finding_detail(self, finding):
        widget = self.detail_widget
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        if finding is None:
            widget.insert("end", T("msg.select_finding"), "muted")
            widget.configure(state="disabled")
            return
        widget.insert("end", "%s\n" % finding.title, "h")
        widget.insert("end", "%s: %s\n\n" % (T("lbl.severity"), sev_label(finding.severity)))
        widget.insert("end", "%s: %s\n" % (T("lbl.ssid"), finding.ssid))
        widget.insert("end", "%s: %s\n\n" % (T("lbl.bssid"), finding.bssid or "-"))
        widget.insert("end", "%s\n" % T("lbl.evidence"), "h")
        for line in finding.evidence:
            widget.insert("end", "  - %s\n" % line)
        widget.insert("end", "\n%s\n" % T("lbl.explanation"), "h")
        for line in textwrap.wrap(finding.why, 44):
            widget.insert("end", line + "\n")
        widget.insert("end", "\n%s\n" % T("lbl.fix"), "h")
        for line in textwrap.wrap(finding.fix, 44):
            widget.insert("end", line + "\n")
        widget.configure(state="disabled")

    # -- 5. local network ---------------------------------------------
    def _build_localnet(self):
        body = self.section("localnet", "nav.localnet")
        bar = tk.Frame(body, bg=COL["bg"])
        bar.pack(fill="x", pady=(0, 8))
        self.button(bar, "btn.refresh", self.refresh_localnet, primary=True).pack(
            side="right" if LANG == "ar" else "left"
        )
        localnet = self.state["localnet"]
        if localnet and localnet.error:
            self.label(body, localnet.error, fg=COL["warn"]).pack(
                anchor="e" if LANG == "ar" else "w", pady=(0, 6)
            )
        frame, tree = self.make_table(
            body,
            [
                ("iface", "lbl.adapter", 150),
                ("ip", "lbl.ip", 150),
                ("gw", "lbl.gateway", 140),
                ("dns", "lbl.dns", 200),
                ("dhcp", "lbl.dhcp", 90),
                ("lease", "lbl.lease", 190),
            ],
            height=6,
        )
        frame.pack(fill="x")
        for iface in (localnet.interfaces if localnet else []):
            tree.insert(
                "",
                "end",
                values=(
                    iface.name,
                    ", ".join(iface.ipv4) or "-",
                    ", ".join(iface.gateway) or "-",
                    ", ".join(iface.dns) or "-",
                    iface.dhcp_enabled or "-",
                    iface.lease_expires or "-",
                ),
            )
        frame2, tree2 = self.make_table(
            body,
            [("ip", "lbl.ip", 160), ("mac", "lbl.mac", 190), ("type", "lbl.type", 120)],
            height=9,
        )
        frame2.pack(fill="both", expand=True, pady=(10, 0))
        for entry in (localnet.arp if localnet else []):
            if entry.system:
                continue
            tree2.insert("", "end", values=(entry.ip, entry.mac, entry.kind or "-"))
        canvas = tk.Canvas(body, bg=COL["panel"], height=170, highlightthickness=0)
        canvas.pack(fill="x", pady=(10, 0))
        canvas.bind("<Configure>", lambda _event, c=canvas, l=localnet: self._draw_topology(c, l))
        self._draw_topology(canvas, localnet)

    def _draw_topology(self, canvas, localnet):
        canvas.delete("all")
        canvas.create_text(
            (canvas.winfo_width() or 900) - 12 if LANG == "ar" else 12,
            10,
            text=rtl(T("msg.topology")),
            fill=COL["muted"],
            font=FONT,
            anchor="ne" if LANG == "ar" else "nw",
        )
        if not localnet or not localnet.interfaces:
            return
        iface = localnet.primary()
        if iface is None:
            return
        centre_x, centre_y = 220, 100
        canvas.create_oval(centre_x - 46, centre_y - 26, centre_x + 46, centre_y + 26,
                           outline=COL["accent"], width=2)
        canvas.create_text(centre_x, centre_y, text=(iface.ipv4[0] if iface.ipv4 else "this PC"),
                           fill=COL["fg"], font=FONT_MONO)
        gateway = iface.gateway[0] if iface.gateway else ""
        if gateway:
            canvas.create_line(centre_x + 46, centre_y, centre_x + 150, centre_y, fill=COL["line"], width=2)
            canvas.create_rectangle(centre_x + 150, centre_y - 24, centre_x + 280, centre_y + 24,
                                    outline=COL["accent2"], width=2)
            canvas.create_text(centre_x + 215, centre_y, text=gateway, fill=COL["fg"], font=FONT_MONO)
            canvas.create_text(centre_x + 215, centre_y + 34, text=T("lbl.gateway"),
                               fill=COL["muted"], font=FONT)
        devices = [entry for entry in localnet.arp if not entry.system][:8]
        for index, entry in enumerate(devices):
            y = 40 + index * 20
            canvas.create_line(centre_x - 46, centre_y, 60, y, fill=COL["line"])
            canvas.create_oval(52, y - 5, 62, y + 5, fill=COL["muted"], outline="")
            canvas.create_text(70, y, text="%s  %s" % (entry.ip, entry.mac),
                               fill=COL["muted"], font=FONT_MONO, anchor="w")

    def refresh_localnet(self):
        def work():
            return LocalNetEngine().collect_live()

        def done(result, error):
            if error is not None:
                self.set_status(T("msg.scan_failed", e=str(error)), "err")
                return
            self.state["localnet"] = result
            self.set_status(T("lbl.ready"), "ok")
            self.rebuild("localnet")

        self.run_bg(work, done, T("lbl.status") + "...")

    # -- 6. packet analysis -------------------------------------------
    def _build_pcap(self):
        body = self.section("pcap", "nav.pcap")
        bar = tk.Frame(body, bg=COL["bg"])
        bar.pack(fill="x", pady=(0, 8))
        self.pcap_entry = tk.Entry(
            bar, bg=COL["input"], fg=COL["fg"], insertbackground=COL["accent"], relief="flat",
            font=FONT, width=52,
        )
        self.pcap_entry.pack(side="right" if LANG == "ar" else "left", padx=6)
        if self.state.get("pcap_path"):
            self.pcap_entry.insert(0, self.state["pcap_path"])
        self.button(bar, "btn.analyse", self.analyse_pcap, primary=True).pack(
            side="right" if LANG == "ar" else "left", padx=6
        )
        self.button(bar, "btn.browse", self.browse_pcap).pack(
            side="right" if LANG == "ar" else "left", padx=6
        )
        self.label(body, T("msg.pcap_hint"), fg=COL["muted"]).pack(
            anchor="e" if LANG == "ar" else "w", pady=(0, 6)
        )
        box, widget = self.text_box(body, height=18)
        box.pack(fill="both", expand=True)
        self.pcap_widget = widget
        analysis = self.state.get("pcap")
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        if analysis is None:
            widget.insert("end", T("msg.pcap_hint"), "muted")
        else:
            widget.insert("end", "%s: %s\n" % (T("lbl.file"), analysis.path), "h")
            widget.insert("end", "%s: %s   %s: %s\n" % (T("lbl.format"), analysis.fmt,
                                                        T("lbl.linktype"), analysis.linktype_name))
            widget.insert("end", "%s: %d   %s: %s   %s: %.2fs\n\n" % (
                T("lbl.packets"), analysis.packet_count, T("lbl.bytes"),
                human_bytes(analysis.bytes_total), T("lbl.duration"), analysis.duration))
            widget.insert("end", T("lbl.protocols") + "\n", "h")
            for name, count in sorted(analysis.protocols.items(), key=lambda kv: kv[1], reverse=True):
                widget.insert("end", "  %-22s %d\n" % (name, count))
            widget.insert("end", "\n" + T("lbl.talkers") + "\n", "h")
            for ip, packets, size in analysis.top_talkers():
                widget.insert("end", "  %-40s %6d  %s\n" % (ip, packets, human_bytes(size)))
            if analysis.dns_queries:
                widget.insert("end", "\n" + T("lbl.dns_q") + "\n", "h")
                for name, count in analysis.dns_queries.most_common(30):
                    widget.insert("end", "  %-46s %d\n" % (name, count))
            if analysis.dhcp_events:
                widget.insert("end", "\n" + T("lbl.dhcp_ev") + "\n", "h")
                for event in analysis.dhcp_events[:40]:
                    widget.insert("end", "  %-10s %-18s %-24s %s\n" % (
                        event.get("type") or "", event.get("mac") or "",
                        event.get("hostname") or "", event.get("requested") or ""))
            if analysis.notes:
                widget.insert("end", "\n" + T("lbl.notes") + "\n", "h")
                for note in analysis.notes:
                    widget.insert("end", "  - %s\n" % note, "warn")
        widget.configure(state="disabled")

    def browse_pcap(self):
        path = filedialog.askopenfilename(
            title=T("nav.pcap"),
            filetypes=[("Capture files", "*.pcap *.pcapng *.cap"), ("All files", "*.*")],
        )
        if path:
            self.state["pcap_path"] = path
            self.pcap_entry.delete(0, "end")
            self.pcap_entry.insert(0, path)

    def analyse_pcap(self):
        self.analyse_pcap_path(self.pcap_entry.get().strip().strip('"'))

    def analyse_pcap_path(self, path):
        if not path or not os.path.isfile(path):
            self.set_status(T("msg.file_missing"), "err")
            return
        self.state["pcap_path"] = path
        if getattr(self, "pcap_entry", None) is not None:
            self.pcap_entry.delete(0, "end")
            self.pcap_entry.insert(0, path)

        def work():
            return PcapEngine().analyse(path)

        def done(result, error):
            if error is not None:
                self.set_status(T("msg.pcap_failed", e=str(error)), "err")
                return
            self.state["pcap"] = result
            self.set_status(T("msg.pcap_ok", n=result.packet_count), "ok")
            self.rebuild("pcap")

        self.run_bg(work, done, T("btn.analyse") + "...")

    # -- 7. monitoring ------------------------------------------------
    def _build_monitor(self):
        body = self.section("monitor", "nav.monitor")
        bar = tk.Frame(body, bg=COL["bg"])
        bar.pack(fill="x", pady=(0, 8))
        running = bool(self.monitor and self.monitor.running)
        self.button(
            bar, "btn.stop" if running else "btn.start", self.toggle_monitor, primary=not running
        ).pack(side="right" if LANG == "ar" else "left", padx=(0, 8))
        self.monitor_interval = tk.StringVar(
            value=str(self.storage.get_setting("interval", "30"))
        )
        spin = tk.Spinbox(
            bar, from_=5, to=3600, width=6, textvariable=self.monitor_interval,
            bg=COL["input"], fg=COL["fg"], relief="flat", font=FONT,
            insertbackground=COL["accent"], buttonbackground=COL["panel"],
        )
        spin.pack(side="left" if LANG == "ar" else "right", padx=6)
        tk.Label(bar, text=rtl(T("lbl.interval")), bg=COL["bg"], fg=COL["muted"], font=FONT).pack(
            side="left" if LANG == "ar" else "right", padx=4
        )
        frame, tree = self.make_table(
            body,
            [("time", "lbl.time", 150), ("kind", "lbl.events", 130), ("ssid", "lbl.ssid", 160),
             ("bssid", "lbl.bssid", 150), ("detail", "lbl.detail", 300)],
            height=16,
        )
        frame.pack(fill="both", expand=True)
        self.events_tree = tree
        self._fill_events()

    def _fill_events(self):
        tree = getattr(self, "events_tree", None)
        if tree is None:
            return
        for item in tree.get_children(""):
            tree.delete(item)
        for event in self.state["events"][:200]:
            tree.insert("", "end", values=(
                event.get("ts", ""), event.get("kind", ""), event.get("ssid", ""),
                event.get("bssid", ""), event.get("detail", "")))

    def toggle_monitor(self):
        if self.monitor and self.monitor.running:
            self.monitor.stop()
            self.set_status(T("msg.monitor_stopped"), "warn")
            self.rebuild("monitor")
            return
        if not self.storage.get_setting("notice_accepted", ""):
            self.set_status(T("msg.perm_required"), "err")
            self.show_notice()
            return
        interval = safe_int(self.monitor_interval.get(), 30) or 30
        self.storage.set_setting("interval", interval)
        self.monitor = MonitorEngine(self.storage, interval, self._on_monitor_cycle)
        self.monitor.start()
        self.set_status(T("msg.monitor_running", s=interval), "ok")
        self.rebuild("monitor")

    def _on_monitor_cycle(self, events, scan, error):
        def apply(_result, _error):
            if error:
                self.set_status(error, "err")
                return
            if scan and not scan.ok:
                self.set_status(scan.error, "err")
                return
            for event in events:
                entry = dict(event)
                entry["ts"] = now_iso()
                self.state["events"].insert(0, entry)
            self._fill_events()

        self.uiq.put((apply, None, None))

    # -- 8. history ---------------------------------------------------
    def _build_history(self):
        body = self.section("history", "nav.history")
        bar = tk.Frame(body, bg=COL["bg"])
        bar.pack(fill="x", pady=(0, 8))
        self.button(bar, "btn.refresh", self.rebuild_history, primary=True).pack(
            side="right" if LANG == "ar" else "left"
        )
        self.label(body, T("msg.db_ok", p=self.storage.path), fg=COL["muted"]).pack(
            anchor="e" if LANG == "ar" else "w", pady=(0, 6)
        )
        frame, tree = self.make_table(
            body,
            [("id", "lbl.value", 60), ("ts", "lbl.time", 160), ("source", "lbl.source", 150),
             ("nets", "lbl.networks", 90), ("find", "lbl.findings", 90)],
            height=12,
        )
        frame.pack(fill="both", expand=True)
        self.history_tree = tree
        for row in self.storage.list_scans(200):
            tree.insert("", "end", iid=str(row["id"]), values=(
                row["id"], row["ts"], row["source"], row["network_count"], row["finding_count"]))
        box, widget = self.text_box(body, height=10)
        box.pack(fill="both", expand=True, pady=(10, 0))
        self.history_widget = widget
        widget.insert("end", T("msg.select_scan"), "muted")
        widget.configure(state="disabled")
        tree.bind("<<TreeviewSelect>>", lambda _e: self._on_history_select())

    def rebuild_history(self):
        self.rebuild("history")

    def _on_history_select(self):
        selection = self.history_tree.selection()
        if not selection:
            return
        scan_id = safe_int(selection[0])
        networks, findings = self.storage.scan_detail(scan_id)
        widget = self.history_widget
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("end", "%s #%s\n\n" % (T("lbl.scans"), scan_id), "h")
        for net in networks:
            widget.insert("end", "  %-28s %-18s %-18s %-8s %s\n" % (
                net.get("ssid") or "-", net.get("bssid") or "-", net.get("auth") or "-",
                net.get("enc") or "-", net.get("channel") or "-"))
        widget.insert("end", "\n%s\n" % T("lbl.findings"), "h")
        for item in findings:
            widget.insert("end", "  [%s] %s - %s\n" % (
                item.get("severity"), item.get("rule_id"), item.get("ssid")))
        widget.configure(state="disabled")

    # -- 9. report ----------------------------------------------------
    def _build_report(self):
        body = self.section("report", "nav.report")
        bar = tk.Frame(body, bg=COL["bg"])
        bar.pack(fill="x", pady=(0, 8))
        self.button(bar, "btn.export", self.export_report, primary=True).pack(
            side="right" if LANG == "ar" else "left", padx=(0, 8)
        )
        self.button(bar, "btn.open_report", self.open_report).pack(
            side="right" if LANG == "ar" else "left", padx=8
        )
        box, widget = self.text_box(body, height=20)
        box.pack(fill="both", expand=True)
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        path = self.state.get("report_path")
        if path and os.path.isfile(path):
            widget.insert("end", T("msg.report_saved", p=path), "h")
            widget.insert("end", "\n\n")
            widget.insert("end", T("msg.offline_banner", f=os.path.basename(path)) + "\n", "muted")
        else:
            widget.insert("end", T("msg.export_first"), "muted")
        widget.configure(state="disabled")

    def export_report(self):
        scan = self.state["scan"]
        if not scan:
            self.set_status(T("msg.export_first"), "warn")
            return
        default = "GRIM-report-%s.html" % time.strftime("%Y%m%d-%H%M%S")
        path = filedialog.asksaveasfilename(
            title=T("btn.export"),
            defaultextension=".html",
            initialfile=default,
            filetypes=[("HTML report", "*.html")],
        )
        if not path:
            return
        try:
            ReportEngine().save(
                path,
                scan=scan,
                findings=self.state["findings"],
                localnet=self.state["localnet"],
                events=self.state["events"],
                pcap=self.state["pcap"],
            )
        except Exception as exc:  # noqa: BLE001
            self.set_status(T("msg.report_failed", e=str(exc)), "err")
            return
        self.state["report_path"] = path
        self.set_status(T("msg.report_saved", p=path), "ok")
        self.rebuild("report")

    def open_report(self):
        path = self.state.get("report_path")
        if path and os.path.isfile(path):
            webbrowser.open("file://" + os.path.abspath(path))
        else:
            self.set_status(T("msg.export_first"), "warn")

    # -- 10. settings -------------------------------------------------
    def _build_settings(self):
        body = self.section("settings", "nav.settings")
        box = self.card(body)
        box.pack(fill="x", pady=(0, 10))
        row = tk.Frame(box, bg=COL["panel"])
        row.pack(fill="x", padx=14, pady=10)
        tk.Label(row, text=rtl(T("lbl.language")), bg=COL["panel"], fg=COL["fg"], font=FONT).pack(
            side="right" if LANG == "ar" else "left", padx=(0, 10)
        )
        self.button(row, "btn.switch_lang", self.toggle_lang).pack(
            side="right" if LANG == "ar" else "left"
        )
        tk.Label(row, text="ar / en", bg=COL["panel"], fg=COL["muted"], font=FONT_MONO).pack(
            side="left" if LANG == "ar" else "right", padx=10
        )

        row2 = tk.Frame(box, bg=COL["panel"])
        row2.pack(fill="x", padx=14, pady=10)
        self.shape_var = tk.BooleanVar(value=ARABIC_SHAPING)
        check = tk.Checkbutton(
            row2,
            text=rtl(T("lbl.arabic_shape")),
            variable=self.shape_var,
            command=self.toggle_shaping,
            bg=COL["panel"],
            fg=COL["fg"],
            selectcolor=COL["input"],
            activebackground=COL["panel"],
            activeforeground=COL["accent"],
            font=FONT,
            anchor="e" if LANG == "ar" else "w",
        )
        check.pack(side="right" if LANG == "ar" else "left")
        self.label(
            row2,
            "%s: الشبكة 5 GHz — الإشارة 82%%" % T("lbl.sample"),
            fg=COL["muted"],
        ).pack(side="left" if LANG == "ar" else "right", padx=10)

        box2 = self.card(body, "lbl.notes")
        box2.pack(fill="x", pady=10)
        notes = [
            T("msg.db_ok", p=self.storage.path),
            T("msg.tshark_found", p=which("tshark")) if which("tshark") else T("msg.tshark_missing"),
            T("msg.monitor_win") if is_windows() else T("msg.unsupported_platform"),
        ]
        for note in notes:
            tk.Label(
                box2, text=rtl(note), bg=COL["panel"], fg=COL["muted"], font=FONT,
                wraplength=940, anchor="e" if LANG == "ar" else "w",
                justify="right" if LANG == "ar" else "left",
            ).pack(fill="x", padx=14, pady=4)

    def toggle_shaping(self):
        global ARABIC_SHAPING
        ARABIC_SHAPING = bool(self.shape_var.get())
        self.storage.set_setting("arabic_shape", "on" if ARABIC_SHAPING else "off")
        for key in list(self.frames):
            self.frames.pop(key).destroy()
        self._build_nav()
        current = self.current or "settings"
        self.current = None
        self.show(current)

    # -- 11. about ----------------------------------------------------
    def _build_about(self):
        body = self.section("about", "nav.about")
        box, widget = self.text_box(body, height=22)
        box.pack(fill="both", expand=True)
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("end", "%s  v%s\n" % (APP_NAME, APP_VERSION), "h")
        widget.insert("end", "build %s\n\n" % APP_BUILD)
        widget.insert("end", "%s: %s %s\n" % (T("lbl.platform"), _platform.system(), _platform.release()))
        widget.insert("end", "%s: %s\n" % (T("lbl.version"), sys.version.split()[0]))
        widget.insert("end", "%s: %s\n\n" % (T("lbl.db"), self.storage.path))
        widget.insert("end", T("msg.permission_title") + "\n", "h")
        widget.insert("end", T("msg.permission_body") + "\n\n")
        widget.insert("end", T("lbl.monitor_mode") + "\n", "h")
        widget.insert("end", T("msg.monitor_win") + "\n\n", "warn")
        widget.insert("end", "What this build does not do:\n", "h")
        for line in (
            "no password capture, no handshake capture, no deauthentication, no cracking",
            "no frame injection and no monitor mode (Windows cannot provide it)",
            "no cloud upload: everything stays in the local SQLite file and the exported report",
        ):
            widget.insert("end", "  - %s\n" % line)
        widget.configure(state="disabled")

    # -- actions ------------------------------------------------------
    def start_scan(self):
        if not self.storage.get_setting("notice_accepted", ""):
            self.set_status(T("msg.perm_required"), "err")
            self.show_notice()
            return

        def work():
            scan = DiscoveryEngine().scan_live()
            findings = AssessmentEngine().assess(scan.networks) if scan.ok else []
            return scan, findings

        def done(result, error):
            if error is not None:
                self.set_status(T("msg.scan_failed", e=str(error)), "err")
                return
            scan, findings = result
            self.state["scan"] = scan
            self.state["findings"] = findings
            if scan.ok:
                try:
                    self.storage.save_scan(scan, findings)
                except Exception:
                    traceback.print_exc()
                self.set_status(T("msg.scan_done", n=len(scan.networks), f=len(findings)), "ok")
            else:
                self.set_status(scan.error, "err")
            self.rebuild("discovery")
            if self.current in ("assessment", "dash"):
                self.rebuild(self.current)

        self.run_bg(work, done, T("msg.scanning"))

    def load_netsh_file(self):
        path = filedialog.askopenfilename(
            title=T("btn.load_netsh"),
            filetypes=[("Text", "*.txt *.log"), ("All files", "*.*")],
        )
        if path:
            self.load_scan_file(path)

    def load_scan_file(self, path):
        def work():
            scan = DiscoveryEngine().load_file(path)
            findings = AssessmentEngine().assess(scan.networks)
            return scan, findings

        def done(result, error):
            if error is not None:
                self.set_status(T("msg.load_failed", e=str(error)), "err")
                return
            scan, findings = result
            self.state["scan"] = scan
            self.state["findings"] = findings
            self.set_status(T("msg.loaded", f=os.path.basename(path), n=len(scan.networks)), "ok")
            self.rebuild("discovery")
            if self.current in ("assessment", "dash"):
                self.rebuild(self.current)

        self.run_bg(work, done, T("lbl.status") + "...")

    def on_close(self):
        try:
            if self.monitor:
                self.monitor.stop()
        finally:
            self.root.destroy()


# ------------------------------------------------------------------- CLI
def diagnose():
    """Headless report of what this machine really allows. Used for validation."""
    info = {
        "app": APP_NAME,
        "version": APP_VERSION,
        "build": APP_BUILD,
        "python": sys.version.split()[0],
        "platform": "%s %s" % (_platform.system(), _platform.release()),
        "tkinter": TK_AVAILABLE,
        "wireless_interface": linux_wireless_iface() if is_linux() else "",
        "tshark": which("tshark") or "not installed",
        "db": Storage().path,
    }
    adapters, notes = AdapterEngine().detect()
    info["adapter_notes"] = notes
    info["adapters"] = [
        {
            "name": adapter.name,
            "driver": adapter.driver,
            "state": adapter.state,
            "standards": adapter.standards,
            "bands": adapter.bands,
            "monitor_mode": adapter.monitor,
            "notes": adapter.notes,
        }
        for adapter in adapters
    ]
    scan = DiscoveryEngine().scan_live()
    info["scan"] = {
        "ok": scan.ok,
        "source": scan.source_label,
        "error": scan.error,
        "networks": len(scan.networks),
        "notes": scan.notes,
    }
    localnet = LocalNetEngine().collect_live()
    info["localnet"] = {
        "interfaces": [
            {
                "name": iface.name,
                "ipv4": iface.ipv4,
                "gateway": iface.gateway,
                "dns": iface.dns,
                "wireless": iface.wireless,
            }
            for iface in localnet.interfaces
        ],
        "arp_entries": len(localnet.arp),
        "error": localnet.error,
    }
    return info


def build_parser():
    import argparse

    parser = argparse.ArgumentParser(
        prog="GRIM_WiFi_Security_Suite",
        description="GRIM WiFi Security Suite - authorised wireless assessment only.",
    )
    parser.add_argument("--lang", choices=["ar", "en"], default="", help="interface language")
    parser.add_argument("--section", default="", help="open a section on start")
    parser.add_argument("--load-netsh", default="", help="load a saved netsh scan on start")
    parser.add_argument("--load-pcap", default="", help="analyse a capture file on start")
    parser.add_argument("--scan", action="store_true", help="run a live scan on start")
    parser.add_argument("--db", default="", help="path to the SQLite history file")
    parser.add_argument("--geometry", default="", help="window geometry, e.g. 1400x900")
    parser.add_argument("--diagnose", action="store_true", help="print what this machine allows and exit")
    parser.add_argument("--no-shaping", action="store_true", help="disable Arabic letter shaping")
    return parser


def main(argv=None):
    global LANG, ARABIC_SHAPING
    args = build_parser().parse_args(argv)
    if args.lang:
        LANG = args.lang
    if args.no_shaping:
        ARABIC_SHAPING = False
    if args.diagnose:
        print(json.dumps(diagnose(), indent=2, ensure_ascii=False))
        return 0
    if not TK_AVAILABLE:
        sys.stderr.write(
            "This Python has no tkinter, so the window cannot open. "
            "Install Python from python.org with the tcl/tk option ticked.\n"
        )
        return 2
    root = tk.Tk()
    options = {
        "lang": args.lang or "",
        "section": args.section,
        "db_path": args.db or "",
        "geometry": args.geometry,
    }
    app = GrimApp(root, options)
    if args.load_netsh:
        root.after(300, lambda: app.load_scan_file(args.load_netsh))
    if args.load_pcap:
        root.after(900, lambda: app.analyse_pcap_path(args.load_pcap))
    if args.scan:
        root.after(400, app.start_scan)
    try:
        root.mainloop()
    except KeyboardInterrupt:
        app.on_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

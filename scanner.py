"""محرك التحليل الساكن للملفات. يقرأ الملف فقط ولا يشغّله أبداً."""
import hashlib
import io
import math
import re
import zipfile
from collections import Counter
from pathlib import PurePath

EXECUTABLE = {".exe", ".dll", ".scr", ".com", ".msi", ".sys", ".apk", ".jar", ".elf"}
SCRIPTS = {".bat", ".cmd", ".ps1", ".vbs", ".js", ".sh", ".hta", ".wsf", ".py", ".php"}
DOC_LIKE = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".txt", ".mp4"}
COMPRESSED = {".zip", ".rar", ".7z", ".gz", ".jpg", ".jpeg", ".png", ".gif", ".mp4",
              ".mp3", ".docx", ".xlsx", ".pptx", ".pdf", ".apk", ".jar", ".webp"}

MAGIC = [
    (b"MZ", "برنامج ويندوز (PE)", {".exe", ".dll", ".scr", ".sys", ".com"}),
    (b"\x7fELF", "برنامج لينكس (ELF)", {"", ".elf", ".so", ".bin"}),
    (b"%PDF", "مستند PDF", {".pdf"}),
    (b"PK\x03\x04", "أرشيف ZIP", {".zip", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".apk", ".jar", ".odt"}),
    (b"\x89PNG", "صورة PNG", {".png"}),
    (b"\xff\xd8\xff", "صورة JPEG", {".jpg", ".jpeg"}),
    (b"GIF8", "صورة GIF", {".gif"}),
    (b"Rar!", "أرشيف RAR", {".rar"}),
    (b"\xd0\xcf\x11\xe0", "مستند Office قديم", {".doc", ".xls", ".ppt", ".msi"}),
]

# (النمط، النقاط، الوصف)
PATTERNS = [
    (rb"powershell[^\n]{0,80}\s-(e|enc|encodedcommand)\s", 40, "أمر PowerShell مشفّر"),
    (rb"(invoke-expression|\biex\s*\(|downloadstring\s*\()", 30, "تنزيل أو تنفيذ كود عبر PowerShell"),
    (rb"\b(eval|exec)\s*\(\s*(base64|atob|gzinflate|zlib|__import__)", 35, "تنفيذ كود مخفي بالترميز"),
    (rb"(rm\s+-rf\s+/(\s|\*|$)|format\s+c:|del\s+/[sfq]\s)", 35, "أمر حذف مدمّر"),
    (rb"(vssadmin\s+delete\s+shadows|wbadmin\s+delete)", 50, "حذف النسخ الاحتياطية (سلوك برامج الفدية)"),
    (rb"(CreateRemoteThread|WriteProcessMemory|VirtualAllocEx)", 30, "حقن في عمليات أخرى"),
    (rb"(GetAsyncKeyState|SetWindowsHookEx)", 25, "احتمال تسجيل ضغطات المفاتيح"),
    (rb"(CurrentVersion\\+Run|schtasks\s+/create)", 20, "محاولة التشغيل التلقائي"),
    (rb"(/dev/tcp/|nc\s+-e\s|socket\.socket[\s\S]{0,200}subprocess)", 40, "اتصال عكسي (Reverse Shell)"),
    (rb"(wget|curl)\s+https?://[^\n|]{1,200}\|\s*(ba)?sh", 35, "تنزيل سكربت وتشغيله مباشرة"),
]

LEVELS = [(70, "حرج"), (45, "مرتفع"), (20, "متوسط"), (0, "آمن")]


def entropy(data):
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def level_for(score):
    return next(name for limit, name in LEVELS if score >= limit)


def analyze(filename, data, blocked_ext=(), bad_hashes=(), entropy_limit=7.2):
    findings = []

    def add(points, title):
        findings.append({"points": points, "title": title})

    suffixes = [s.lower().strip() for s in PurePath(filename).suffixes]
    ext = suffixes[-1] if suffixes else ""
    sha256 = hashlib.sha256(data).hexdigest()
    md5 = hashlib.md5(data).hexdigest()

    if sha256 in bad_hashes:
        add(100, "بصمة الملف موجودة في قائمة التهديدات المعروفة")
    if b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in data:
        add(100, "ملف اختبار مضادات الفيروسات EICAR")
    if ext in blocked_ext:
        add(50, f"الامتداد {ext} محظور في الجدار الناري")
    if ext in EXECUTABLE:
        add(25, "ملف تنفيذي")
    elif ext in SCRIPTS:
        add(10, "ملف سكربت قابل للتشغيل")
    if len(suffixes) > 1 and suffixes[-2] in DOC_LIKE and ext in EXECUTABLE | SCRIPTS:
        add(45, "امتداد مزدوج مخادع")
    if "\u202e" in filename:
        add(60, "اسم الملف يحتوي محرف عكس الاتجاه لإخفاء الامتداد")

    filetype = "نص" if data and b"\x00" not in data[:4096] else "بيانات ثنائية"
    for magic, label, allowed in MAGIC:
        if data.startswith(magic):
            filetype = label
            if ext not in allowed:
                add(35, f"المحتوى ({label}) لا يطابق الامتداد {ext or 'الفارغ'}")
            break

    for regex, points, title in PATTERNS:
        if re.search(regex, data, re.IGNORECASE):
            add(points, title)

    if data.startswith(b"%PDF"):
        if re.search(rb"/(JavaScript|JS)\b", data):
            add(30, "ملف PDF يحتوي JavaScript")
        if re.search(rb"/(OpenAction|Launch)\b", data):
            add(15, "ملف PDF ينفّذ إجراءً عند الفتح")

    if data.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                infos = z.infolist()
                names = [i.filename.lower() for i in infos]
                if any(n.endswith("vbaproject.bin") for n in names):
                    add(40, "المستند يحتوي ماكرو (VBA)")
                if ext == ".zip" and any(PurePath(n).suffix in EXECUTABLE | SCRIPTS for n in names):
                    add(30, "الأرشيف يحتوي ملفات قابلة للتشغيل")
                if any(i.flag_bits & 1 for i in infos):
                    add(20, "أرشيف محمي بكلمة سر ولا يمكن فحص محتواه")
                total = sum(i.file_size for i in infos)
                if total > 100 * 1024 * 1024 and total > 100 * len(data):
                    add(60, "احتمال قنبلة ضغط (Zip Bomb)")
        except (zipfile.BadZipFile, OSError):
            add(15, "أرشيف تالف أو غير قابل للقراءة")

    ent = entropy(data)
    if ent > entropy_limit and ext not in COMPRESSED and len(data) > 1024:
        add(20, "عشوائية عالية: الملف قد يكون مشفّراً أو مضغوطاً لإخفاء محتواه")

    score = min(100, sum(f["points"] for f in findings))
    return {"sha256": sha256, "md5": md5, "size": len(data), "filetype": filetype,
            "entropy": round(ent, 2), "score": score, "level": level_for(score),
            "findings": sorted(findings, key=lambda f: -f["points"])}

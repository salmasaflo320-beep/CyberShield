"""CyberShield - نظام ذكي لمراقبة وتحليل أمان الملفات."""
import csv
import io
import json
import os
import platform
import secrets
import shutil
import uuid
from datetime import date, timedelta
from functools import wraps
from pathlib import Path

from flask import (Flask, Response, abort, flash, g, jsonify, redirect,
                   render_template, request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

import database as db
import scanner

app = Flask(__name__)
db.init()

KEY_FILE = db.DATA / "secret.key"
if not KEY_FILE.exists():
    KEY_FILE.write_text(secrets.token_hex(32))
app.config.update(SECRET_KEY=KEY_FILE.read_text(), SESSION_COOKIE_SAMESITE="Lax",
                  MAX_CONTENT_LENGTH=200 * 1024 * 1024)

LOGIN_FAILS = {}
LEVEL_CLASS = {"آمن": "ok", "متوسط": "warn", "مرتفع": "high", "حرج": "crit"}


# ---------- أدوات مساعدة ----------
def query(sql, args=(), one=False):
    with g.con:
        rows = g.con.execute(sql, args).fetchall()
    return (rows[0] if rows else None) if one else rows


def execute(sql, args=()):
    with g.con:
        return g.con.execute(sql, args).lastrowid


def setting(key):
    return query("SELECT value FROM settings WHERE key=?", (key,), one=True)["value"]


def log(kind, message):
    execute("INSERT INTO activity(user_id,kind,message,ip,created) VALUES(?,?,?,?,?)",
            (g.user["id"] if g.user else None, kind, message, request.remote_addr, db.now()))


def scope(column="user_id"):
    """المدير يرى الكل، والمستخدم العادي يرى بياناته فقط."""
    if g.user["role"] == "admin":
        return "1=1", ()
    return f"{column}=?", (g.user["id"],)


@app.before_request
def before():
    g.con = db.connect()
    g.user = None
    if request.endpoint == "static":
        return
    if query("SELECT 1 FROM rules WHERE kind='ip' AND value=?", (request.remote_addr,)):
        abort(403)
    if "uid" in session:
        g.user = query("SELECT * FROM users WHERE id=? AND active=1", (session["uid"],), one=True)
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST":
        token = request.form.get("csrf", "")
        if not secrets.compare_digest(token.encode(), session["csrf"].encode()):
            abort(400)


@app.teardown_request
def close(_):
    if "con" in g:
        g.con.close()


def login_required(view):
    @wraps(view)
    def wrapper(*a, **k):
        if not g.user:
            return redirect(url_for("login"))
        return view(*a, **k)
    return wrapper


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapper(*a, **k):
        if g.user["role"] != "admin":
            abort(403)
        return view(*a, **k)
    return wrapper


@app.context_processor
def inject():
    unseen = 0
    if g.get("user"):
        where, args = scope()
        unseen = query(f"SELECT COUNT(*) c FROM alerts WHERE seen=0 AND {where}", args, one=True)["c"]
    return {"user": g.get("user"), "unseen": unseen, "csrf": session.get("csrf"),
            "lc": LEVEL_CLASS}


# ---------- تسجيل الدخول ----------
@app.route("/login", methods=["GET", "POST"])
def login():
    first = query("SELECT COUNT(*) c FROM users", one=True)["c"] == 0
    if request.method == "POST":
        name = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if request.form.get("mode") == "register":
            if not first and setting("allow_register") != "1":
                flash("إنشاء الحسابات متوقف حالياً", "crit")
            elif len(name) < 3 or len(password) < 8:
                flash("الاسم 3 أحرف على الأقل وكلمة المرور 8 على الأقل", "crit")
            elif query("SELECT 1 FROM users WHERE username=?", (name,)):
                flash("اسم المستخدم موجود مسبقاً", "crit")
            else:
                uid = execute("INSERT INTO users(username,password,role,created) VALUES(?,?,?,?)",
                              (name, generate_password_hash(password),
                               "admin" if first else "user", db.now()))
                session.clear()
                session["uid"] = uid
                return redirect(url_for("dashboard"))
        else:
            ip = request.remote_addr
            count, since = LOGIN_FAILS.get(ip, (0, date.today()))
            if since != date.today():
                count = 0
            row = query("SELECT * FROM users WHERE username=?", (name,), one=True)
            if count >= 10:
                flash("محاولات كثيرة، أعد تشغيل البرنامج أو حاول لاحقاً", "crit")
            elif row and row["active"] and check_password_hash(row["password"], password):
                LOGIN_FAILS.pop(ip, None)
                session.clear()
                session["uid"] = row["id"]
                g.user = row
                log("login", "تسجيل دخول ناجح")
                return redirect(url_for("dashboard"))
            else:
                LOGIN_FAILS[ip] = (count + 1, date.today())
                log("fail", f"محاولة دخول فاشلة للحساب: {name[:30]}")
                flash("بيانات الدخول غير صحيحة", "crit")
    return render_template("login.html", first=first)


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------- لوحة التحكم ----------
def stats():
    where, args = scope()
    total = query(f"SELECT COUNT(*) c FROM scans WHERE {where}", args, one=True)["c"]
    open_rows = query(f"SELECT score FROM scans WHERE {where} AND score>=20 "
                      "AND status IN ('مكتشف','في الحجر')", args)
    penalty = sum(3 if r["score"] < 45 else 8 if r["score"] < 70 else 15
                  for r in open_rows)
    security = max(0, 100 - penalty)
    last = query(f"SELECT created FROM scans WHERE {where} ORDER BY id DESC LIMIT 1", args, one=True)
    state = "مستقر" if security >= 85 else "يحتاج انتباه" if security >= 55 else "في خطر"
    levels = {name: 0 for name in LEVEL_CLASS}
    for r in query(f"SELECT level, COUNT(*) c FROM scans WHERE {where} GROUP BY level", args):
        levels[r["level"]] = r["c"]
    days = []
    for i in range(6, -1, -1):
        d = (date.today() - timedelta(days=i)).isoformat()
        r = query(f"SELECT COUNT(*) c, SUM(score>=20) t FROM scans WHERE {where} "
                  "AND substr(created,1,10)=?", args + (d,), one=True)
        days.append({"day": d[5:], "count": r["c"], "threats": r["t"] or 0})
    return {"total": total, "threats": len(open_rows), "security": security, "state": state,
            "last": last["created"] if last else None, "levels": levels, "days": days,
            "peak": max([d["count"] for d in days] + [1])}


def recent_activity(limit=6):
    where, args = scope()
    return query(f"SELECT * FROM activity WHERE {where} ORDER BY id DESC LIMIT {int(limit)}", args)


@app.route("/")
@login_required
def dashboard():
    return render_template("dashboard.html", s=stats(), activity=recent_activity(),
                           protected=setting("auto_quarantine") == "1")


# ---------- الفحص ----------
def scan_bytes(filename, data, keep=True):
    blocked = {r["value"] for r in query("SELECT value FROM rules WHERE kind='ext'")}
    hashes = {r["value"] for r in query("SELECT value FROM rules WHERE kind='hash'")}
    res = scanner.analyze(filename, data, blocked, hashes, float(setting("entropy_limit")))
    stored, status = None, "سليم"
    if res["score"] >= 20:
        status = "مكتشف"
        if keep and setting("auto_quarantine") == "1" and res["score"] >= 45:
            stored = uuid.uuid4().hex + ".quarantine"
            # XOR يمنع تشغيل الملف المحجور بالخطأ
            (db.QUARANTINE / stored).write_bytes(bytes(b ^ 0x5A for b in data))
            status = "في الحجر"
    sid = execute(
        "INSERT INTO scans(user_id,filename,stored,size,sha256,md5,filetype,entropy,score,"
        "level,findings,status,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (g.user["id"], filename[:250], stored, res["size"], res["sha256"], res["md5"],
         res["filetype"], res["entropy"], res["score"], res["level"],
         json.dumps(res["findings"], ensure_ascii=False), status, db.now()))
    if res["score"] >= int(setting("alert_score")):
        execute("INSERT INTO alerts(user_id,scan_id,message,level,created) VALUES(?,?,?,?,?)",
                (g.user["id"], sid, f"تهديد في الملف: {filename[:80]}", res["level"], db.now()))
    log("threat" if res["score"] >= 20 else "scan", f"فحص {filename[:60]} - {res['level']}")
    return sid


@app.route("/scan", methods=["GET", "POST"])
@login_required
def scan():
    max_bytes = int(setting("max_mb")) * 1024 * 1024
    if request.method == "POST":
        ids = []
        for f in request.files.getlist("files")[:20]:
            if not f.filename:
                continue
            data = f.read(max_bytes + 1)
            if len(data) > max_bytes:
                flash(f"{f.filename}: أكبر من الحد المسموح", "warn")
                continue
            ids.append(scan_bytes(f.filename, data))
        if len(ids) == 1:
            return redirect(url_for("result", sid=ids[0]))
        if ids:
            flash(f"تم فحص {len(ids)} ملفات", "ok")
            return redirect(url_for("history"))
        flash("لم يتم فحص أي ملف", "warn")
    return render_template("scan.html", max_mb=setting("max_mb"))


@app.post("/scan/folder")
@admin_required
def scan_folder():
    """فحص مجلد على الجهاز (للمدير فقط). لا يعدّل الملفات الأصلية."""
    raw = request.form.get("path", "").strip().strip('"')
    folder = Path(raw).expanduser()
    if not raw or not folder.is_dir():
        flash("المسار غير موجود", "crit")
        return redirect(url_for("scan"))
    max_bytes = int(setting("max_mb")) * 1024 * 1024
    count = skipped = 0
    for root, dirs, files in os.walk(folder):
        dirs[:] = [d for d in dirs if Path(root, d).resolve() != db.DATA.resolve()]
        for name in files:
            if count >= 500:
                break
            p = Path(root, name)
            try:
                if p.is_symlink() or not p.is_file() or p.stat().st_size > max_bytes:
                    skipped += 1
                    continue
                scan_bytes(name, p.read_bytes(), keep=False)
                count += 1
            except OSError:
                skipped += 1
    flash(f"تم فحص {count} ملف وتخطي {skipped} (الحد 500 ملف في المرة)", "ok")
    return redirect(url_for("history"))


def get_scan(sid):
    where, args = scope()
    row = query(f"SELECT * FROM scans WHERE id=? AND {where}", (sid,) + args, one=True)
    if not row:
        abort(404)
    return row


@app.route("/result/<int:sid>")
@login_required
def result(sid):
    row = get_scan(sid)
    return render_template("result.html", r=row, findings=json.loads(row["findings"]))


@app.post("/result/<int:sid>/<action>")
@login_required
def act(sid, action):
    row = get_scan(sid)
    if action not in ("ignore", "delete"):
        abort(404)
    if row["stored"]:
        (db.QUARANTINE / row["stored"]).unlink(missing_ok=True)
    status = "تم التجاهل" if action == "ignore" else "محذوف من الحجر"
    execute("UPDATE scans SET status=?, stored=NULL WHERE id=?", (status, sid))
    log("action", f"{status}: {row['filename'][:60]}")
    flash("تم تنفيذ الإجراء", "ok")
    return redirect(url_for("result", sid=sid))


@app.route("/history")
@login_required
def history():
    where, args = scope()
    q = request.args.get("q", "").strip()
    level = request.args.get("level", "")
    sql, params = f"SELECT * FROM scans WHERE {where}", list(args)
    if q:
        sql += " AND (filename LIKE ? OR sha256 LIKE ?)"
        params += [f"%{q}%", f"{q}%"]
    if level in LEVEL_CLASS:
        sql += " AND level=?"
        params.append(level)
    rows = query(sql + " ORDER BY id DESC LIMIT 500", params)
    return render_template("history.html", rows=rows, q=q, level=level)


# ---------- المراقبة والتنبيهات ----------
@app.route("/monitor")
@login_required
def monitor():
    where, args = scope()
    threats = query(f"SELECT * FROM scans WHERE {where} AND score>=20 ORDER BY id DESC LIMIT 100", args)
    alerts = query(f"SELECT * FROM alerts WHERE {where} ORDER BY id DESC LIMIT 50", args)
    return render_template("monitor.html", threats=threats, alerts=alerts)


@app.post("/alerts/read")
@login_required
def read_alerts():
    where, args = scope()
    execute(f"UPDATE alerts SET seen=1 WHERE {where}", args)
    return redirect(url_for("monitor"))


@app.route("/api/activity")
@login_required
def api_activity():
    return jsonify([{"kind": r["kind"], "message": r["message"], "created": r["created"]}
                    for r in recent_activity(12)])


# ---------- الجدار الناري ----------
@app.route("/firewall", methods=["GET", "POST"])
@admin_required
def firewall():
    if request.method == "POST":
        if "delete" in request.form:
            execute("DELETE FROM rules WHERE id=?", (request.form["delete"],))
            log("action", "حذف قاعدة من الجدار الناري")
        else:
            kind = request.form.get("kind")
            value = request.form.get("value", "").strip().lower()
            if kind == "ext" and value and not value.startswith("."):
                value = "." + value
            if kind not in ("ip", "ext", "hash") or not value:
                flash("قيمة غير صالحة", "crit")
            elif kind == "ip" and value == request.remote_addr:
                flash("لا يمكنك حظر جهازك الحالي", "crit")
            elif kind == "hash" and (len(value) != 64 or set(value) - set("0123456789abcdef")):
                flash("بصمة SHA-256 يجب أن تكون 64 محرفاً", "crit")
            else:
                execute("INSERT OR IGNORE INTO rules(kind,value,created) VALUES(?,?,?)",
                        (kind, value, db.now()))
                log("action", f"إضافة قاعدة حظر: {value[:40]}")
                flash("تمت إضافة القاعدة", "ok")
        return redirect(url_for("firewall"))
    return render_template("firewall.html", rules=query("SELECT * FROM rules ORDER BY id DESC"))


# ---------- الإعدادات والمستخدمون ----------
@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    if request.method == "POST":
        form, what = request.form, request.form.get("what")
        if what == "password":
            if not check_password_hash(g.user["password"], form.get("old", "")):
                flash("كلمة المرور الحالية خاطئة", "crit")
            elif len(form.get("new", "")) < 8:
                flash("كلمة المرور الجديدة 8 أحرف على الأقل", "crit")
            else:
                execute("UPDATE users SET password=? WHERE id=?",
                        (generate_password_hash(form["new"]), g.user["id"]))
                flash("تم تغيير كلمة المرور", "ok")
        elif g.user["role"] != "admin":
            abort(403)
        elif what == "system":
            try:
                values = {"max_mb": str(min(200, max(1, int(form["max_mb"])))),
                          "alert_score": str(min(100, max(1, int(form["alert_score"])))),
                          "entropy_limit": str(min(8.0, max(5.0, float(form["entropy_limit"])))),
                          "auto_quarantine": "1" if "auto_quarantine" in form else "0",
                          "allow_register": "1" if "allow_register" in form else "0"}
                for k, v in values.items():
                    execute("UPDATE settings SET value=? WHERE key=?", (v, k))
                log("action", "تحديث إعدادات النظام")
                flash("تم حفظ الإعدادات", "ok")
            except (ValueError, KeyError):
                flash("قيم غير صالحة", "crit")
        elif what == "user":
            uid = int(form.get("uid", 0))
            if uid == g.user["id"]:
                flash("لا يمكنك تعديل حسابك من هنا", "warn")
            elif form.get("do") == "role":
                execute("UPDATE users SET role=CASE role WHEN 'admin' THEN 'user' ELSE 'admin' END "
                        "WHERE id=?", (uid,))
            elif form.get("do") == "toggle":
                execute("UPDATE users SET active=1-active WHERE id=?", (uid,))
            elif form.get("do") == "delete":
                execute("DELETE FROM users WHERE id=?", (uid,))
        return redirect(url_for("settings"))
    conf = {r["key"]: r["value"] for r in query("SELECT * FROM settings")}
    users = query("SELECT * FROM users ORDER BY id") if g.user["role"] == "admin" else []
    return render_template("settings.html", conf=conf, users=users)


# ---------- التقارير ----------
@app.route("/reports")
@login_required
def reports():
    where, args = scope()
    top = query(f"SELECT * FROM scans WHERE {where} AND score>=20 ORDER BY score DESC LIMIT 10", args)
    return render_template("reports.html", s=stats(), top=top, today=db.now())


@app.route("/reports.csv")
@login_required
def export_csv():
    where, args = scope()
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["التاريخ", "الملف", "الحجم", "النوع", "الدرجة", "المستوى", "الحالة", "SHA-256"])
    for r in query(f"SELECT * FROM scans WHERE {where} ORDER BY id DESC", args):
        name = r["filename"]
        if name.startswith(("=", "+", "-", "@")):
            name = "'" + name
        w.writerow([r["created"], name, r["size"], r["filetype"], r["score"],
                    r["level"], r["status"], r["sha256"]])
    return Response("\ufeff" + out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=cybershield.csv"})


# ---------- أدوات ----------
@app.post("/tools/protect")
@admin_required
def toggle_protection():
    execute("UPDATE settings SET value=CASE value WHEN '1' THEN '0' ELSE '1' END "
            "WHERE key='auto_quarantine'")
    log("action", "تغيير حالة الحماية الفورية")
    return redirect(url_for("dashboard"))


@app.post("/tools/clean")
@admin_required
def clean():
    """يحذف من مجلد الحجر الملفات غير المرتبطة بأي سجل، ويمسح الأنشطة الأقدم من 30 يوماً."""
    used = {r["stored"] for r in query("SELECT stored FROM scans WHERE stored IS NOT NULL")}
    removed = 0
    for p in db.QUARANTINE.glob("*.quarantine"):
        if p.name not in used:
            p.unlink()
            removed += 1
    limit = (date.today() - timedelta(days=30)).isoformat()
    execute("DELETE FROM activity WHERE created<?", (limit,))
    log("action", f"تنظيف النظام: حذف {removed} ملف")
    flash(f"تم التنظيف ({removed} ملف غير مستخدم)", "ok")
    return redirect(url_for("dashboard"))


@app.route("/about")
@login_required
def about():
    total, used, free = shutil.disk_usage(db.BASE)
    info = {"نظام التشغيل": f"{platform.system()} {platform.release()}",
            "إصدار بايثون": platform.python_version(),
            "المساحة الحرة": f"{free / 1e9:.1f} GB من {total / 1e9:.1f} GB"}
    return render_template("about.html", info=info)


if __name__ == "__main__":
    print("CyberShield يعمل على: http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=False)

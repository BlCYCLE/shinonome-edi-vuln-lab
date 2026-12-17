# 東雲商事 統合EDI・勤怠ポータル (fictional company) - an intentionally vulnerable training web app. Never expose it to a network.
import base64, csv, datetime, hashlib, io, os, pathlib, re, secrets, sqlite3, time, xml.sax
from xml.sax import handler as sax_handler
from flask import Flask, request, redirect, render_template_string, g, abort, jsonify, make_response
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "edi.db")
FLAG_SSO = "FLAG{predictable_token_admin}"
FLAG_BILLING = "FLAG{forced_browsing_billing}"
ROLE_JA = {"admin": "管理者", "manager": "部長", "staff": "一般", "supplier": "取引先"}
ST_JA = {"pending": ("申請中", "badge-pending"), "approved": ("承認済", "badge-approved"), "rejected": ("差戻し", "badge-rejected")}

SESSIONS = {}  # VULN #3: custom server-side session store (EDISESSID)
RESETS = {}    # username -> reset token

LAYOUT = """<!doctype html><html lang="ja"><head><meta charset="utf-8"><title>{{ title }} | SHINONOME-EDI</title>
<link rel="stylesheet" href="/static/style.css"></head><body>
<header class="app-header"><div class="brand">東雲商事 統合EDI・勤怠ポータル<span class="brand-sub">SHINONOME-EDI</span></div>
<div class="header-meta"><span class="env-tag">教育用環境</span>
{% if me %}<span class="header-user">{{ me.display }}（{{ role_ja[me.role] }}）</span><a href="/logout">ログアウト</a>{% endif %}</div></header>
{% if me %}<div class="app-shell"><nav class="sidebar">
<div class="nav-group"><div class="nav-title">EDI業務</div>
<a class="nav-link{{ ' is-active' if active=='orders' }}" href="/orders">発注一覧・取込</a>
<a class="nav-link{{ ' is-active' if active=='billing' }}" href="/billing">請求明細出力</a></div>
{% if me.role != 'supplier' %}<div class="nav-group"><div class="nav-title">勤怠・経費</div>
<a class="nav-link{{ ' is-active' if active=='attendance' }}" href="/attendance">勤怠申請</a>
{% if me.role in ('manager','admin') %}<a class="nav-link{{ ' is-active' if active=='approvals' }}" href="/approvals">一括承認</a>{% endif %}</div>{% endif %}
<div class="nav-group"><div class="nav-title">アカウント</div>
<a class="nav-link{{ ' is-active' if active=='profile' }}" href="/profile">プロフィール</a></div>
{% if me.role == 'admin' %}<div class="nav-group"><div class="nav-title">システム管理</div>
<a class="nav-link{{ ' is-active' if active=='admin' }}" href="/admin">管理ダッシュボード</a>
<a class="nav-link{{ ' is-active' if active=='billedit' }}" href="/admin/billing/edit">請求金額修正</a></div>{% endif %}
</nav><main class="main-content">__BODY__</main></div>
{% else %}<div class="auth-wrap">__BODY__</div>{% endif %}</body></html>"""


def page(body, title="", active="", **kw):
    return render_template_string(LAYOUT.replace("__BODY__", body), title=title, active=active,
                                  me=g.me, role_ja=ROLE_JA, st=ST_JA, **kw)


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    if "db" in g:
        g.db.close()


def init_db():
    if os.path.exists(DB):
        os.remove(DB)
    c = sqlite3.connect(DB)
    c.executescript("""
    CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, pw TEXT, display TEXT, role TEXT);
    CREATE TABLE orders(id INTEGER PRIMARY KEY, supplier_id INTEGER, po TEXT, item TEXT, qty INTEGER, amount INTEGER, note TEXT);
    CREATE TABLE billing(id INTEGER PRIMARY KEY, supplier_id INTEGER, po TEXT, amount INTEGER, note TEXT);
    CREATE TABLE attendance(id INTEGER PRIMARY KEY, uid INTEGER, day TEXT, route TEXT, amount INTEGER, note TEXT, status TEXT);
    """)
    users = [(1, "admin", "Adm1n#Shinonome2026", "システム管理者", "admin"),
             (2, "suzuki", "suzuki123", "鈴木 部長", "manager"),
             (3, "tanaka", "tanaka123", "田中 太郎", "staff"),
             (4, "sato-shoji", "sato123", "佐藤商事", "supplier"),
             (5, "yamada-buhin", "yamada123", "山田部品", "supplier")]
    c.executemany("INSERT INTO users VALUES(?,?,?,?,?)", [(i, u, generate_password_hash(p), d, r) for i, u, p, d, r in users])
    seed = [(4, "PO-001", "ボルトM8", 100, 50000, "定期納品"), (4, "PO-002", "ナットM8", 200, 32000, ""),
            (5, "PO-003", "ベアリング", 20, 118000, "急ぎ"), (5, "PO-004", "ゴムパッキン", 500, 45000, "")]
    for s in seed:
        c.execute("INSERT INTO orders(supplier_id,po,item,qty,amount,note) VALUES(?,?,?,?,?,?)", s)
        c.execute("INSERT INTO billing(supplier_id,po,amount,note) VALUES(?,?,?,?)", (s[0], s[1], s[4], s[5]))
    c.executemany("INSERT INTO attendance(uid,day,route,amount,note,status) VALUES(3,?,?,?,?,?)", [
        ("2026-12-15", "東京〜品川", 920, "客先訪問", "rejected"), ("2026-12-16", "東京〜新橋", 340, "定例会議", "approved"),
        ("2026-12-17", "東京〜渋谷", 680, "仕様確認", "pending"), ("2026-12-18", "東京〜品川", 340, "客先定例", "pending")])
    c.commit()
    c.close()


@app.before_request
def load_session():
    # VULN #3: accepts EDISESSID from the URL as-is and never rotates it on login
    sid = request.args.get("EDISESSID") or request.cookies.get("EDISESSID")
    g.set_cookie = bool(request.args.get("EDISESSID")) or sid not in SESSIONS
    g.sid = sid if sid else secrets.token_hex(8)
    g.s = SESSIONS.setdefault(g.sid, {})
    g.me = None
    if g.s.get("uid"):
        g.me = db().execute("SELECT id,username,display,role FROM users WHERE id=?", (g.s["uid"],)).fetchone()


@app.after_request
def put_cookie(resp):
    if g.get("set_cookie"):
        resp.set_cookie("EDISESSID", g.sid)
    return resp


def need_login():
    return None if g.me else redirect("/login")


def login_as(uid):
    g.s["uid"] = uid  # VULN #3: no session id rotation


def b64(s):
    return base64.b64encode(s.encode()).decode()


def sso_token(uid):
    return b64(f"{uid}:{datetime.date.today():%Y%m%d}")  # VULN #4: predictable


@app.route("/")
def index():
    return redirect("/orders" if g.me else "/login")


@app.route("/login", methods=["GET", "POST"])
def login():
    msg = ""
    if request.method == "POST":
        row = db().execute("SELECT id,pw FROM users WHERE username=?", (request.form.get("username", ""),)).fetchone()
        if row and check_password_hash(row["pw"], request.form.get("password", "")):
            login_as(row["id"])
            return redirect("/orders")
        msg = "ユーザーIDまたはパスワードが正しくありません。"
    return page("""<div class="panel auth-card"><div class="panel-head"><span class="panel-title">システムログイン</span></div>
<div class="panel-body">{% if msg %}<div class="alert alert-danger">{{ msg }}</div>{% endif %}
<form method="post"><div class="form-field"><label class="form-label">ユーザーID <span class="form-required">必須</span></label>
<input class="form-input" name="username"></div><div class="form-field"><label class="form-label">パスワード <span class="form-required">必須</span></label>
<input class="form-input" type="password" name="password"></div>
<div class="form-actions"><button class="btn btn-primary">ログイン</button></div></form>
<div class="auth-footer"><a href="/reset">パスワードをお忘れの方</a></div></div></div>""", title="ログイン", msg=msg)


@app.route("/sso")
def sso():
    # VULN #4: token = base64("uid:YYYYMMDD"), unsigned
    try:
        uid, day = base64.b64decode(request.args.get("token", "")).decode().split(":")
        ok = day == f"{datetime.date.today():%Y%m%d}" and db().execute("SELECT 1 FROM users WHERE id=?", (int(uid),)).fetchone()
    except Exception:
        ok = False
    if not ok:
        return redirect("/login")
    login_as(int(uid))
    return redirect("/orders")


@app.route("/reset", methods=["GET", "POST"])
def reset():
    msg, kind = "", "info"
    if request.method == "POST":
        f = request.form
        u = f.get("username", "")
        if f.get("action") == "request":
            if db().execute("SELECT 1 FROM users WHERE username=?", (u,)).fetchone():
                # VULN #5: md5(username + unix seconds)[:10] - low entropy, guessable from the response Date header
                RESETS[u] = hashlib.md5((u + str(int(time.time()))).encode()).hexdigest()[:10]
            msg = "登録済みのユーザーIDであれば、再設定トークンを送付しました。"
        elif RESETS.get(u) and f.get("token") == RESETS[u] and f.get("password"):
            db().execute("UPDATE users SET pw=? WHERE username=?", (generate_password_hash(f["password"]), u))
            db().commit()
            del RESETS[u]
            msg, kind = "パスワードを変更しました。", "success"
        else:
            msg, kind = "トークンが正しくありません。", "danger"
    return page("""<div class="panel auth-card"><div class="panel-head"><span class="panel-title">パスワード再設定の申請</span></div><div class="panel-body">
{% if msg %}<div class="alert alert-{{ kind }}">{{ msg }}</div>{% endif %}
<form method="post"><input type="hidden" name="action" value="request"><div class="form-field"><label class="form-label">ユーザーID <span class="form-required">必須</span></label>
<input class="form-input" name="username"></div><div class="form-actions"><button class="btn btn-primary">トークンを送付</button></div></form></div></div>
<div class="panel auth-card mt-md"><div class="panel-head"><span class="panel-title">トークンで再設定</span></div><div class="panel-body">
<form method="post"><input type="hidden" name="action" value="confirm"><div class="form-field"><label class="form-label">ユーザーID</label><input class="form-input" name="username"></div>
<div class="form-field"><label class="form-label">トークン</label><input class="form-input" name="token"></div>
<div class="form-field"><label class="form-label">新しいパスワード</label><input class="form-input" type="password" name="password"></div>
<div class="form-actions"><button class="btn btn-primary">変更する</button></div></form>
<div class="auth-footer"><a href="/login">ログインへ戻る</a></div></div></div>""", title="パスワード再設定", msg=msg, kind=kind)


@app.route("/logout")
def logout():
    SESSIONS.pop(g.sid, None)
    return redirect("/login")


@app.route("/profile")
def profile():
    r = need_login()
    if r:
        return r
    return page("""<div class="page-head"><div><h1 class="page-title">プロフィール</h1></div></div>
<div class="panel"><div class="panel-body"><div class="table-wrap"><table class="data-table">
<tr><th>ユーザーID</th><td>{{ me.username }}</td></tr><tr><th>表示名</th><td>{{ me.display }}</td></tr><tr><th>権限</th><td><span class="badge badge-neutral">{{ role_ja[me.role] }}</span></td></tr></table></div></div></div>
<div class="panel mt-md"><div class="panel-head"><span class="panel-title">レガシー簡易ログイン</span></div><div class="panel-body">
<p class="form-help">旧システム連携用の簡易ログインURLです。</p>
<div class="code-box">/sso?token={{ tok }}</div></div></div>""", title="プロフィール", active="profile", tok=sso_token(g.me["id"]))


@app.route("/admin")
def admin():
    r = need_login()
    if r:
        return r
    if g.me["role"] != "admin":
        abort(403)
    users = db().execute("SELECT id,username,display,role FROM users").fetchall()
    return page("""<div class="page-head"><div><h1 class="page-title">管理ダッシュボード</h1></div></div>
<div class="alert alert-success">管理者確認コード: <span class="code-box">""" + FLAG_SSO + """</span></div>
<div class="panel"><div class="panel-head"><span class="panel-title">ユーザー一覧</span></div><div class="table-wrap"><table class="data-table">
<tr><th>ID</th><th>ユーザーID</th><th>表示名</th><th>権限</th></tr>
{% for u in users %}<tr><td class="col-code">{{ u.id }}</td><td>{{ u.username }}</td><td>{{ u.display }}</td><td><span class="badge badge-neutral">{{ role_ja[u.role] }}</span></td></tr>{% endfor %}</table></div></div>""",
                title="管理", active="admin", users=users)


# ---- order upload / XML parser ----
class OrderHandler(sax_handler.ContentHandler):
    FIELDS = ("po", "item", "qty", "amount", "note")

    def __init__(self):
        super().__init__()
        self.rows, self.cur, self.field, self.buf = [], None, None, ""

    def startElement(self, name, attrs):
        if name == "order":
            self.cur = {}
        elif self.cur is not None and name in self.FIELDS:
            self.field, self.buf = name, ""

    def characters(self, content):
        if self.field:
            self.buf += content

    def endElement(self, name):
        if name == self.field:
            self.cur[name], self.field = self.buf, None
        elif name == "order" and self.cur is not None:
            self.rows.append(self.cur)
            self.cur = None


def parse_xml(data):
    h = OrderHandler()
    p = xml.sax.make_parser()
    # VULN #2: XXE - external entities enabled; systemId is the app folder, so the relative SYSTEM "secret/edi_master.conf" resolves
    p.setFeature(sax_handler.feature_external_ges, True)
    p.setContentHandler(h)
    src = xml.sax.xmlreader.InputSource()
    src.setByteStream(io.BytesIO(data))
    src.setSystemId(pathlib.Path(BASE, "order.xml").as_uri())
    p.parse(src)
    return h.rows


def to_int(v):
    try:
        return int(str(v).replace(",", "").strip())
    except ValueError:
        return 0


def parse_csv(data):
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("cp932", "replace")
    rows = []
    for r in csv.reader(io.StringIO(text)):
        if len(r) >= 5 and r[0] != "発注番号":
            rows.append(dict(zip(OrderHandler.FIELDS, r[:5])))
    return rows


def store_orders(rows, uid):
    for r in rows:
        amount = to_int(r.get("amount"))
        db().execute("INSERT INTO orders(supplier_id,po,item,qty,amount,note) VALUES(?,?,?,?,?,?)",
                     (uid, r.get("po", ""), r.get("item", ""), to_int(r.get("qty")), amount, r.get("note", "")))
        db().execute("INSERT INTO billing(supplier_id,po,amount,note) VALUES(?,?,?,?)", (uid, r.get("po", ""), amount, r.get("note", "")))
    db().commit()


@app.route("/orders", methods=["GET", "POST"])
def orders():
    r = need_login()
    if r:
        return r
    msg, kind = "", "info"
    if request.method == "POST":
        f = request.files.get("file")
        try:
            data = f.read() if f else b""
            rows = parse_xml(data) if f.filename.lower().endswith(".xml") else parse_csv(data)
            store_orders(rows, g.me["id"])
            msg, kind = f"{len(rows)}件を取り込みました。", "success"
        except Exception as e:
            msg, kind = f"取込エラー: {e}", "danger"
    sql, args = "SELECT o.*,u.display FROM orders o LEFT JOIN users u ON u.id=o.supplier_id", ()
    if g.me["role"] == "supplier":
        sql, args = sql + " WHERE o.supplier_id=?", (g.me["id"],)
    rows = db().execute(sql + " ORDER BY o.id DESC", args).fetchall()
    return page("""<div class="page-head"><div><h1 class="page-title">発注管理・EDI取込</h1></div>
<div class="page-actions"><a class="btn btn-primary" href="/billing/export.csv">請求明細CSV出力</a></div></div>
{% if msg %}<div class="alert alert-{{ kind }}">{{ msg }}</div>{% endif %}
<div class="panel"><div class="panel-head"><span class="panel-title">発注書一括アップロード（CSV / XML）</span></div><div class="panel-body">
<form method="post" enctype="multipart/form-data"><div class="upload-zone"><input type="file" name="file" accept=".csv,.xml">
<button class="btn btn-primary">アップロード</button><p class="form-help">※ CSV列: 発注番号,品目,数量,金額,備考 / XMLはUTF-8・Shift_JIS対応</p></div></form></div></div>
<div class="panel mt-md"><div class="panel-head"><span class="panel-title">発注データ一覧（全 {{ rows|length }} 件）</span></div><div class="table-wrap"><table class="data-table">
<tr><th>発注番号</th><th>取引先</th><th>品目</th><th>数量</th><th>金額</th><th>備考</th></tr>
{% for o in rows %}<tr><td class="col-code">{{ o.po }}</td><td>{{ o.display }}</td><td>{{ o.item }}</td><td class="col-num">{{ o.qty }}</td>
<td class="col-num">{{ '{:,}'.format(o.amount) }}</td><td>{{ o.note }}</td></tr>{% endfor %}</table></div></div>""",
                title="発注一覧", active="orders", rows=rows, msg=msg, kind=kind)


@app.route("/api/legacy/import", methods=["POST"])
def legacy_import():
    if not g.me:
        return jsonify(error="login required"), 401
    data = request.get_data()
    if re.search(rb'encoding\s*=\s*["\']shift_jis["\']', data[:200], re.I):
        # the legacy system sends Shift_JIS (cp932) bodies: convert to UTF-8, then parse
        data = re.sub(r'encoding\s*=\s*["\']shift_jis["\']', 'encoding="UTF-8"', data.decode("cp932", "replace"), count=1, flags=re.I).encode("utf-8")
    try:
        rows = parse_xml(data)
    except Exception as e:
        return jsonify(error=str(e)), 400
    store_orders(rows, g.me["id"])
    return jsonify(imported=len(rows), orders=rows)


# ---- billing statements ----
def billing_rows():
    sql, args = "SELECT b.id,b.po,b.amount,b.note,u.display FROM billing b LEFT JOIN users u ON u.id=b.supplier_id", ()
    if g.me["role"] == "supplier":
        sql, args = sql + " WHERE b.supplier_id=?", (g.me["id"],)
    return db().execute(sql + " ORDER BY b.id", args).fetchall()


@app.route("/billing")
def billing():
    r = need_login()
    if r:
        return r
    rows = billing_rows()
    return page("""<div class="page-head"><div><h1 class="page-title">請求明細（精算内訳）出力</h1></div>
<div class="page-actions"><a class="btn btn-primary" href="/billing/export.csv">CSVダウンロード</a></div></div>
<div class="alert alert-info">出力形式: Shift_JIS (cp932) / Excel取込対応</div>
<div class="kpi-row"><div class="kpi-box"><div class="kpi-label">対象件数</div><div class="kpi-value">{{ rows|length }}件</div></div>
<div class="kpi-box"><div class="kpi-label">請求合計</div><div class="kpi-value">¥{{ '{:,}'.format(total) }}</div></div>
<div class="kpi-box"><div class="kpi-label">対象月</div><div class="kpi-value">{{ month }}</div></div></div>
<div class="panel"><div class="panel-head"><span class="panel-title">出力プレビュー</span></div><div class="table-wrap"><table class="data-table">
<tr><th>請求ID</th><th>取引先</th><th>発注番号</th><th>金額（税込）</th><th>備考</th><th>状態</th></tr>
{% for b in rows %}<tr><td class="col-code">BL-{{ '%03d'|format(b.id) }}</td><td>{{ b.display }}</td><td class="col-code">{{ b.po }}</td>
<td class="col-num">{{ '{:,}'.format(b.amount) }}</td><td>{{ b.note }}</td><td><span class="badge badge-approved">確定</span></td></tr>{% endfor %}</table></div></div>""",
                title="請求明細", active="billing", rows=rows, total=sum(b["amount"] for b in rows), month=f"{datetime.date.today():%Y-%m}")


@app.route("/billing/export.csv")
def billing_export():
    r = need_login()
    if r:
        return r
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\r\n")
    w.writerow(["請求ID", "取引先", "発注番号", "金額", "備考"])
    for b in billing_rows():  # VULN #1: CSV injection - cells starting with = + - @ are not escaped
        w.writerow([f"BL-{b['id']:03d}", b["display"], b["po"], b["amount"], b["note"]])
    resp = make_response(out.getvalue().encode("cp932", "replace"))
    resp.headers["Content-Type"] = "text/csv; charset=Shift_JIS"
    resp.headers["Content-Disposition"] = "attachment; filename=billing.csv"
    return resp


@app.route("/admin/billing/edit", methods=["GET", "POST"])
def billing_edit():
    r = need_login()  # VULN #6: forced browsing - only the menu is admin-only; the route checks login only
    if r:
        return r
    if request.method == "POST":
        db().execute("UPDATE billing SET amount=? WHERE id=?", (to_int(request.form.get("amount")), to_int(request.form.get("id"))))
        db().commit()
        return redirect("/admin/billing/edit")
    rows = db().execute("SELECT b.id,b.po,b.amount,u.display FROM billing b LEFT JOIN users u ON u.id=b.supplier_id ORDER BY b.id").fetchall()
    return page("""<div class="page-head"><div><h1 class="page-title">請求データ修正（管理機能）</h1></div></div>
<div class="alert alert-warning">管理者専用機能：確定済み請求額の直接修正を行います。 <span class="code-box">""" + FLAG_BILLING + """</span></div>
<div class="panel"><div class="panel-head"><span class="panel-title">請求レコード一覧</span></div><div class="table-wrap"><table class="data-table">
<tr><th>請求ID</th><th>取引先</th><th>発注番号</th><th>現在金額</th><th>修正後金額</th><th>操作</th></tr>
{% for b in rows %}<tr><td class="col-code"><form id="f{{ b.id }}" method="post"></form>BL-{{ '%03d'|format(b.id) }}<input form="f{{ b.id }}" type="hidden" name="id" value="{{ b.id }}"></td><td>{{ b.display }}</td>
<td class="col-code">{{ b.po }}</td><td class="col-num">{{ '{:,}'.format(b.amount) }}</td>
<td><input form="f{{ b.id }}" class="form-input input-num" name="amount" value="{{ b.amount }}"></td><td class="col-actions"><button form="f{{ b.id }}" class="btn btn-primary btn-sm">更新</button></td></tr>{% endfor %}</table></div></div>""",
                title="請求金額修正", active="billedit", rows=rows)


# ---- attendance & bulk approval ----
@app.route("/attendance", methods=["GET", "POST"])
def attendance():
    r = need_login()
    if r:
        return r
    if g.me["role"] == "supplier":
        abort(403)
    if request.method == "POST":
        f = request.form
        db().execute("INSERT INTO attendance(uid,day,route,amount,note,status) VALUES(?,?,?,?,?,'pending')",
                     (g.me["id"], f.get("day", ""), f.get("route", ""), to_int(f.get("amount")), f.get("note", "")))
        db().commit()
        return redirect("/attendance")
    rows = db().execute("SELECT * FROM attendance WHERE uid=? ORDER BY id DESC", (g.me["id"],)).fetchall()
    return page("""<div class="page-head"><div><h1 class="page-title">勤怠・交通費精算申請</h1></div></div>
<div class="panel"><div class="panel-head"><span class="panel-title">新規申請</span></div><div class="panel-body"><form method="post"><div class="form-grid">
<div class="form-field"><label class="form-label">勤務日 <span class="form-required">必須</span></label><input class="form-input" name="day" value="{{ today }}"></div>
<div class="form-field"><label class="form-label">区間・経路</label><input class="form-input" name="route"></div>
<div class="form-field"><label class="form-label">交通費(円)</label><input class="form-input" name="amount"></div>
<div class="form-field"><label class="form-label">備考</label><input class="form-input" name="note"></div></div>
<div class="form-actions"><button class="btn btn-primary">申請する</button></div></form></div></div>
<div class="panel mt-md"><div class="panel-head"><span class="panel-title">自分の申請履歴</span></div><div class="table-wrap"><table class="data-table">
<tr><th>申請ID</th><th>対象日</th><th>経路</th><th>金額</th><th>備考</th><th>ステータス</th></tr>
{% for a in rows %}<tr><td class="col-code">AT-{{ '%03d'|format(a.id) }}</td><td class="col-code">{{ a.day }}</td><td>{{ a.route }}</td>
<td class="col-num">¥{{ '{:,}'.format(a.amount) }}</td><td>{{ a.note }}</td><td><span class="badge {{ st[a.status][1] }}">{{ st[a.status][0] }}</span></td></tr>{% endfor %}</table></div></div>""",
                title="勤怠申請", active="attendance", rows=rows, today=f"{datetime.date.today():%Y-%m-%d}")


@app.route("/approvals", methods=["GET", "POST"])
def approvals():
    r = need_login()
    if r:
        return r
    if g.me["role"] not in ("manager", "admin"):
        abort(403)
    if request.method == "POST":
        new = "approved" if request.form.get("action") == "approve" else "rejected"
        for i in request.form.getlist("ids"):
            db().execute("UPDATE attendance SET status=? WHERE id=? AND status='pending'", (new, to_int(i)))
        db().commit()
        return redirect("/approvals")
    rows = db().execute("SELECT a.*,u.display FROM attendance a LEFT JOIN users u ON u.id=a.uid ORDER BY a.id DESC").fetchall()
    return page("""<div class="page-head"><div><h1 class="page-title">勤怠・交通費 一括承認</h1></div></div>
<div class="panel"><div class="panel-head"><span class="panel-title">承認待ち一覧</span></div><form method="post">
<div class="toolbar"><div class="toolbar-group">選択項目を:
<button class="btn btn-primary" name="action" value="approve">一括承認</button><button class="btn btn-danger" name="action" value="reject">一括差戻し</button></div></div>
<div class="table-wrap"><table class="data-table"><tr><th class="col-check"></th><th>申請ID</th><th>申請者</th><th>対象日</th><th>経路</th><th>金額</th><th>状態</th></tr>
{% for a in rows %}<tr><td class="col-check">{% if a.status == 'pending' %}<input type="checkbox" name="ids" value="{{ a.id }}">{% endif %}</td>
<td class="col-code">AT-{{ '%03d'|format(a.id) }}</td><td>{{ a.display }}</td><td class="col-code">{{ a.day }}</td><td>{{ a.route }}</td>
<td class="col-num">¥{{ '{:,}'.format(a.amount) }}</td><td><span class="badge {{ st[a.status][1] }}">{{ st[a.status][0] }}</span></td></tr>{% endfor %}</table></div></form></div>""",
                title="一括承認", active="approvals", rows=rows)


@app.errorhandler(403)
def forbidden(_):
    return page('<div class="alert alert-danger">権限がありません。</div>', title="403"), 403


@app.errorhandler(404)
def not_found(_):
    return page('<div class="alert alert-danger">ページが見つかりません。</div>', title="404"), 404


if __name__ == "__main__":
    init_db()
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", 5001)), threaded=True)

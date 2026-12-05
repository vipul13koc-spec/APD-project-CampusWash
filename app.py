from flask import Flask, request, redirect, url_for, session, render_template_string, flash, jsonify, abort
import sqlite3, os, secrets, hmac, re
from pathlib import Path
from datetime import date, timedelta
from contextlib import contextmanager
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps

BASE = Path(__file__).resolve().parent
app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get('SECRET_KEY') or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax'
)
DB = Path(os.environ.get('CAMPUSWASH_DB', str(BASE / 'campuswash.db')))
SERVICES = {
    'Wash & Fold': (60, 'kg', '🧺'),
    'Wash & Iron': (90, 'kg', '👕'),
    'Ironing': (10, 'piece', '👔'),
    'Drying': (30, 'kg', '☀️'),
    'Express Wash': (120, 'kg', '⚡')
}
STAGES = ['Booked', 'Picked up', 'Washing', 'Ready', 'Delivered']
SLOTS = ['8 AM - 10 AM', '12 PM - 2 PM', '5 PM - 7 PM']
PAYMENTS = ['Cash on delivery', 'Online payment']
ONLINE_METHODS = ['UPI', 'Card', 'Net Banking']


@contextmanager
def db():
    c = sqlite3.connect(DB, timeout=10)
    c.row_factory = sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON')
    try:
        with c:
            yield c
    finally:
        c.close()


def init_db():
    with db() as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS orders(
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id),
            service TEXT NOT NULL,
            quantity INTEGER NOT NULL,
            amount INTEGER NOT NULL,
            hostel TEXT NOT NULL,
            room TEXT NOT NULL,
            pickup TEXT NOT NULL,
            slot TEXT NOT NULL,
            payment TEXT NOT NULL,
            status TEXT DEFAULT 'Booked',
            created TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS notifications(
            id INTEGER PRIMARY KEY,
            user_id INTEGER REFERENCES users(id),
            message TEXT NOT NULL,
            seen INTEGER DEFAULT 0,
            created TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS feedback(
            id INTEGER PRIMARY KEY,
            user_id INTEGER REFERENCES users(id),
            order_id INTEGER UNIQUE REFERENCES orders(id),
            rating INTEGER CHECK(rating BETWEEN 1 AND 5),
            comment TEXT,
            created TEXT DEFAULT CURRENT_TIMESTAMP
        );
        ''')
        if 'role' not in [r['name'] for r in c.execute('PRAGMA table_info(users)')]:
            c.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'student'")
        c.execute("UPDATE orders SET payment=replace(payment, 'Test payment completed via', 'Payment details recorded via') WHERE payment LIKE '%Test payment completed via%'")
        c.execute("UPDATE notifications SET message=replace(message, 'Test payment completed via', 'Payment details recorded via') WHERE message LIKE '%Test payment completed via%'")
        email = os.environ.get('ADMIN_EMAIL', '').strip().lower()
        pw = os.environ.get('ADMIN_PASSWORD', '')
        if email and len(pw) >= 8:
            c.execute(
                "INSERT OR IGNORE INTO users(name,email,password,role) VALUES(?,?,?,'admin')",
                ('CampusWash Admin', email, generate_password_hash(pw))
            )


def notify(c, uid, msg):
    c.execute('INSERT INTO notifications(user_id,message) VALUES(?,?)', (uid, msg))


def current():
    with db() as c:
        return c.execute('SELECT id,name,email,role FROM users WHERE id=?', (session.get('uid'),)).fetchone()


def protected(fn):
    @wraps(fn)
    def inner(*a, **k):
        if not current():
            return redirect(url_for('home'))
        return fn(*a, **k)
    return inner


@app.before_request
def csrf_check():
    if 'csrf' not in session:
        session['csrf'] = secrets.token_hex(24)
    if request.method == 'POST' and not hmac.compare_digest(session['csrf'], request.form.get('csrf', '')):
        abort(400, 'Invalid form token. Reload the page.')


def view(page, **kw):
    u = current()
    unread = 0
    if u:
        with db() as c:
            unread = c.execute('SELECT count(*) FROM notifications WHERE user_id=? AND seen=0', (u['id'],)).fetchone()[0]
    return render_template_string(
        HTML,
        page=page,
        u=u,
        unread=unread,
        csrf=session['csrf'],
        services=SERVICES,
        stages=STAGES,
        slots=SLOTS,
        payments=PAYMENTS,
        online_methods=ONLINE_METHODS,
        today=date.today().isoformat(),
        lastday=(date.today() + timedelta(days=30)).isoformat(),
        **kw
    )


@app.get('/')
def home():
    if current():
        return redirect(url_for('dashboard'))
    return view('auth', mode=request.args.get('mode', 'login'))


@app.post('/signup')
def signup():
    name = request.form.get('name', '').strip()
    email = request.form.get('email', '').strip().lower()
    pw = request.form.get('password', '')
    if not name or len(name) > 100 or not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', email) or len(pw) < 8 or len(pw) > 128:
        flash('Enter a valid name, email and password of 8–128 characters.')
        return redirect('/?mode=signup')
    try:
        with db() as c:
            uid = c.execute(
                'INSERT INTO users(name,email,password) VALUES(?,?,?)',
                (name, email, generate_password_hash(pw))
            ).lastrowid
            notify(c, uid, 'Welcome to CampusWash! Your account is ready.')
    except sqlite3.IntegrityError:
        flash('Email already registered. Please log in.')
        return redirect('/')
    flash('Account created. Please log in.', 'success')
    return redirect('/')


@app.post('/login')
def login():
    with db() as c:
        u = c.execute('SELECT * FROM users WHERE email=?', (request.form.get('email', '').strip().lower(),)).fetchone()
    if not u:
        flash('No account found. Please sign up first.')
        return redirect('/?mode=signup')
    if check_password_hash(u['password'], request.form.get('password', '')):
        session.clear()
        session['uid'] = u['id']
        return redirect('/dashboard')
    flash('Incorrect password. Please try again.')
    return redirect('/')


@app.post('/logout')
def logout():
    session.clear()
    return redirect('/')


@app.get('/dashboard')
@protected
def dashboard():
    u = current()
    if u['role'] == 'admin':
        return redirect('/admin')
    with db() as c:
        orders = c.execute('SELECT * FROM orders WHERE user_id=? ORDER BY id DESC', (u['id'],)).fetchall()
    return view(
        'dashboard',
        orders=orders,
        active=sum(o['status'] not in ('Delivered', 'Cancelled') for o in orders),
        done=sum(o['status'] == 'Delivered' for o in orders),
        spent=sum(o['amount'] for o in orders if o['status'] != 'Cancelled')
    )


@app.get('/book')
@protected
def book():
    if current()['role'] == 'admin':
        return redirect('/admin')
    return view('book', selected=request.args.get('service', 'Wash & Fold'))


@app.post('/book')
@protected
def place_order():
    if current()['role'] == 'admin':
        return redirect('/admin')
    f = request.form
    service = f.get('service')
    hostel = f.get('hostel', '').strip()
    room = f.get('room', '').strip()
    slot = f.get('slot')
    payment = f.get('payment')
    online_method = f.get('online_method', '').strip()
    payer = f.get('payer', '').strip()

    try:
        qty = int(f.get('quantity', ''))
        pickup = date.fromisoformat(f.get('pickup', ''))
        if service not in SERVICES or not 1 <= qty <= 30 or not hostel or not room or len(hostel) > 100 or len(room) > 30:
            raise ValueError()
        if not date.today() <= pickup <= date.today() + timedelta(days=30) or slot not in SLOTS or payment not in PAYMENTS:
            raise ValueError()
        if payment == 'Online payment':
            if online_method not in ONLINE_METHODS or not payer or len(payer) > 100 or f.get('demo_confirm') != 'yes':
                raise ValueError()
    except (ValueError, TypeError):
        flash('Check all booking details and select a valid pickup and payment option.')
        return redirect('/book')

    uid = session['uid']
    total = qty * SERVICES[service][0]
    payment_text = payment
    pay_note = ''
    if payment == 'Online payment':
        txn = 'TXN' + secrets.token_hex(4).upper()
        payment_text = f'Online payment · Payment details recorded via {online_method} · {txn}'
        pay_note = f' Payment details recorded via {online_method}. No money collected. Reference: {txn}.'

    with db() as c:
        oid = c.execute(
            'INSERT INTO orders(user_id,service,quantity,amount,hostel,room,pickup,slot,payment) VALUES(?,?,?,?,?,?,?,?,?)',
            (uid, service, qty, total, hostel, room, pickup.isoformat(), slot, payment_text)
        ).lastrowid
        notify(c, uid, f'Order CW-{oid:05d} confirmed. Pickup on {pickup} ({slot}).{pay_note}')

    flash('Booking confirmed!', 'success')
    return redirect(url_for('track', oid=oid))


@app.get('/orders')
@protected
def orders():
    if current()['role'] == 'admin':
        return redirect('/admin')
    with db() as c:
        rows = c.execute('SELECT * FROM orders WHERE user_id=? ORDER BY id DESC', (session['uid'],)).fetchall()
    return view('orders', orders=rows)


@app.get('/track/<int:oid>')
@protected
def track(oid):
    if current()['role'] == 'admin':
        return redirect('/admin')
    with db() as c:
        o = c.execute('SELECT * FROM orders WHERE id=? AND user_id=?', (oid, session['uid'])).fetchone()
        fb = c.execute('SELECT * FROM feedback WHERE order_id=? AND user_id=?', (oid, session['uid'])).fetchone()
    if not o:
        abort(404)
    return view('track', o=o, step=STAGES.index(o['status']) if o['status'] in STAGES else -1, fb=fb)


@app.post('/cancel/<int:oid>')
@protected
def cancel(oid):
    if current()['role'] == 'admin':
        return redirect('/admin')
    with db() as c:
        r = c.execute("UPDATE orders SET status='Cancelled' WHERE id=? AND user_id=? AND status='Booked'", (oid, session['uid']))
        if r.rowcount:
            notify(c, session['uid'], f'Order CW-{oid:05d} cancelled.')
    return redirect(url_for('track', oid=oid))


@app.get('/notifications')
@protected
def notifications():
    if current()['role'] == 'admin': return redirect('/admin')
    with db() as c:
        rows = c.execute('SELECT * FROM notifications WHERE user_id=? ORDER BY id DESC', (session['uid'],)).fetchall()
    return view('notifications', notes=rows)


@app.post('/notifications/read')
@protected
def read_notes():
    if current()['role'] == 'admin': abort(403)
    with db() as c:
        c.execute('UPDATE notifications SET seen=1 WHERE user_id=?', (session['uid'],))
    return redirect('/notifications')


@app.get('/feedback')
@protected
def feedback_page():
    if current()['role'] == 'admin':
        return redirect('/admin')
    with db() as c:
        rows = c.execute('SELECT * FROM feedback WHERE user_id=? ORDER BY id DESC', (session['uid'],)).fetchall()
        eligible = c.execute("SELECT * FROM orders WHERE user_id=? AND status='Delivered' AND id NOT IN (SELECT order_id FROM feedback WHERE order_id IS NOT NULL) ORDER BY id DESC", (session['uid'],)).fetchall()
    return view('feedback', ratings=rows, eligible=eligible)


@app.post('/feedback')
@protected
def submit_feedback():
    if current()['role'] == 'admin':
        abort(403)
    try:
        rating = int(request.form.get('rating', ''))
        raw = request.form.get('order_id', '')
        oid = int(raw) if raw else None
    except ValueError:
        abort(400)
    comment = request.form.get('comment', '').strip()[:1000]
    if not 1 <= rating <= 5 or not comment:
        flash('Please select a rating and enter your feedback.')
        return redirect('/feedback')
    with db() as c:
        if oid is not None and not c.execute("SELECT id FROM orders WHERE id=? AND user_id=? AND status='Delivered'", (oid, session['uid'])).fetchone():
            abort(403)
        result = c.execute('INSERT OR IGNORE INTO feedback(user_id,order_id,rating,comment) VALUES(?,?,?,?)', (session['uid'], oid, rating, comment))
        if not result.rowcount:
            flash('Feedback for this order already exists.')
            return redirect('/feedback')
    flash('Thank you for your feedback!', 'success')
    return redirect('/feedback')


@app.post('/feedback/<int:oid>')
@protected
def feedback(oid):
    if current()['role'] == 'admin':
        return redirect('/admin')
    try:
        rating = int(request.form.get('rating', ''))
    except ValueError:
        abort(400)
    if not 1 <= rating <= 5:
        abort(400)
    with db() as c:
        if not c.execute("SELECT id FROM orders WHERE id=? AND user_id=? AND status='Delivered'", (oid, session['uid'])).fetchone():
            abort(403)
        c.execute(
            'INSERT OR IGNORE INTO feedback(user_id,order_id,rating,comment) VALUES(?,?,?,?)',
            (session['uid'], oid, rating, request.form.get('comment', '')[:1000])
        )
    flash('Thank you for your feedback!', 'success')
    return redirect(url_for('track', oid=oid))


@app.get('/admin')
@protected
def admin():
    if current()['role'] != 'admin':
        abort(403)
    with db() as c:
        rows = c.execute('SELECT orders.*,users.name FROM orders JOIN users ON users.id=orders.user_id ORDER BY orders.id DESC').fetchall()
        ratings = c.execute('SELECT feedback.*,users.name FROM feedback JOIN users ON users.id=feedback.user_id ORDER BY feedback.id DESC').fetchall()
    return view('admin', orders=rows, ratings=ratings)


@app.post('/admin/status/<int:oid>')
@protected
def update_status(oid):
    if current()['role'] != 'admin':
        abort(403)
    with db() as c:
        o = c.execute('SELECT * FROM orders WHERE id=?', (oid,)).fetchone()
        if not o:
            abort(404)
        if o['status'] in STAGES[:-1]:
            status = STAGES[STAGES.index(o['status']) + 1]
            c.execute('UPDATE orders SET status=? WHERE id=?', (status, oid))
            notify(c, o['user_id'], f'Order CW-{oid:05d}: {status}.')
    return redirect('/admin')


def latest_order_for_user(uid):
    with db() as c:
        return c.execute('SELECT * FROM orders WHERE user_id=? ORDER BY id DESC LIMIT 1', (uid,)).fetchone()


def chatbot_answer(message, uid):
    q = (message or '').lower().strip()[:500]
    words = set(re.findall(r'[a-z0-9]+', q))

    greeting_words = {'hi', 'hello', 'hey', 'hii', 'hlo', 'good', 'morning', 'evening'}
    if words & greeting_words:
        return 'Hi! I am your CampusWash assistant. I can help with booking, prices, payment, pickup slots, tracking, cancellation, feedback, notifications and services.'

    if any(x in q for x in ('track', 'status', 'my order', 'where', 'delivery', 'delivered')):
        with db() as c:
            m = re.search(r'\b(?:cw-)?(\d+)\b', q)
            o = c.execute('SELECT * FROM orders WHERE user_id=? AND id=?', (uid, int(m.group(1)))).fetchone() if m and len(m.group(1)) < 12 else c.execute('SELECT * FROM orders WHERE user_id=? ORDER BY id DESC LIMIT 1', (uid,)).fetchone()
        if o:
            return f"Order CW-{o['id']:05d} is currently '{o['status']}'. Pickup date: {o['pickup']}, slot: {o['slot']}, payment: {o['payment']}."
        return 'You do not have any matching order yet. Open Book Laundry to place your first order.'

    if any(x in q for x in ('price', 'cost', 'rate', 'charge', 'how much', 'pricing')):
        return 'Our current prices are: ' + '; '.join(f'{s}: ₹{p}/{unit}' for s, (p, unit, _) in SERVICES.items()) + '.'

    if any(x in q for x in ('service', 'services', 'wash', 'iron', 'dry', 'express', 'book')):
        return 'Available services are Wash & Fold, Wash & Iron, Ironing, Drying and Express Wash. Open Book Laundry, select a service, enter quantity, hostel, room, pickup date, slot and payment method, then confirm your booking.'

    if any(x in q for x in ('payment', 'upi', 'card', 'net banking', 'cash')):
        return 'CampusWash supports Cash on delivery and Online payment. For online payment, choose UPI, Card or Net Banking while booking. The checkout uses sample details and generates a reference. No money is collected.'

    if any(x in q for x in ('pickup', 'time', 'slot', 'schedule', 'date')):
        return 'You can schedule pickup for the next 30 days. Available slots are 8 AM - 10 AM, 12 PM - 2 PM and 5 PM - 7 PM.'

    if any(x in q for x in ('cancel', 'stop', 'remove order')):
        return 'A booking can be cancelled while its status is still Booked. Open My Orders → Track → Cancel booking.'

    if any(x in q for x in ('feedback', 'complaint', 'review', 'rating')):
        return 'Open Feedback in the navigation to submit a suggestion or complaint at any time. You can also rate a delivered order from its tracking page.'

    if any(x in q for x in ('notification', 'alert', 'update')):
        return 'You will see booking confirmations and status updates in the Notifications section. Unread notifications appear with a count near the bell icon.'

    if any(x in q for x in ('hostel', 'room', 'address', 'location')):
        return 'While booking, enter your hostel or PG name and room number so pickup and delivery are easy to manage.'

    if any(x in q for x in ('admin', 'staff')):
        return 'Admin users can open the Admin page to move orders step by step from Booked to Delivered and review student feedback.'

    latest = latest_order_for_user(uid)
    if latest:
        return f"CampusWash helps you book laundry, track orders, view notifications and manage payments. Your latest order is CW-{latest['id']:05d} and its current status is '{latest['status']}'. If you want, ask me about prices, pickup timing, payment, cancellation or your order status."
    return 'CampusWash helps students book laundry services, track orders, choose payment methods, receive notifications and give feedback. You can ask me anything about booking, services, prices, pickup slots, online payment, cancellation or tracking.'


@app.post('/chat')
@protected
def chat():
    if current()['role'] == 'admin': abort(403)
    return jsonify(answer=chatbot_answer(request.form.get('message', ''), session['uid']))


HTML = '''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CampusWash | Fresh clothes, happy campus</title>
<style>
:root{--p:#0f766e;--p2:#14b8a6;--bg:#f5f9fa;--card:#ffffff;--ink:#17324d;--muted:#66788a;--border:#d9e4ea;--shadow:0 12px 30px rgba(15,118,110,.08)}
*{box-sizing:border-box}body{margin:0;font-family:Segoe UI,Arial,sans-serif;background:linear-gradient(180deg,#f6fbfc,#eff7f9);color:var(--ink)}a{text-decoration:none;color:var(--p)}
nav{display:flex;justify-content:space-between;align-items:center;padding:18px 26px;background:#fff;box-shadow:0 2px 12px rgba(0,0,0,.04);position:sticky;top:0;z-index:5}
.brand{font-size:20px;font-weight:800;color:var(--p);display:flex;align-items:center;gap:10px}.brand::before{content:'🧺';font-size:24px}
.links{display:flex;gap:16px;align-items:center;flex-wrap:wrap}.links a{font-weight:600}.wrap{max-width:1140px;margin:28px auto;padding:0 18px}.hero{background:linear-gradient(135deg,#0f766e,#0e7490);color:#fff;border-radius:26px;padding:34px;box-shadow:var(--shadow)}
.hero h1{font-size:clamp(34px,6vw,62px);line-height:1.05;margin:10px 0 14px}.hero p{max-width:780px;line-height:1.7;color:#e7f7f5}.pill{display:inline-block;background:#d6f5ef;color:#0f766e;border-radius:999px;padding:8px 14px;font-size:12px;font-weight:700}
.auth{display:grid;grid-template-columns:1.15fr .95fr;gap:22px;align-items:stretch}.card{background:var(--card);border:1px solid var(--border);border-radius:22px;padding:24px;box-shadow:0 8px 24px rgba(15,118,110,.05)}
h1,h2,h3{margin:0 0 12px}.muted{color:var(--muted)}.tabs{display:flex;gap:10px;background:#edf7f6;border-radius:16px;padding:7px;margin:14px 0 22px}.tabs a{flex:1;text-align:center;padding:12px 14px;border-radius:12px;font-weight:700;color:#446}.tabs a.active{background:var(--p);color:#fff}
label{display:block;margin:14px 0 7px;font-weight:600}input,select,textarea{width:100%;padding:14px 15px;border-radius:14px;border:1px solid var(--border);font:inherit;background:#fff}textarea{min-height:110px;resize:vertical}
button,.btn{background:var(--p);color:#fff;border:none;border-radius:14px;padding:13px 18px;font-weight:700;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;gap:8px}.secondary{background:#eff7f7;color:var(--p);border:1px solid #cfe8e4}.danger{background:#dc2626}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:18px}.two{display:grid;grid-template-columns:1.15fr .85fr;gap:22px}.flash{background:#fef2f2;border:1px solid #fecaca;color:#991b1b;border-radius:16px;padding:12px 14px;margin-bottom:16px}.flash.success{background:#e5f7ef;border:1px solid #a7e3c9;color:#08734f}.auth form button{margin-top:22px}.auth form input{margin-bottom:5px}.two form>button{margin-top:20px}
.metric{font-size:38px;font-weight:800;color:var(--p)}.section{margin:26px 0 12px}.serviceicon{font-size:34px}.price{font-size:30px;font-weight:800;color:var(--p)}footer{text-align:center;padding:22px;color:#7b8b9c}
.tablewrap{overflow:auto}table{width:100%;border-collapse:collapse;font-size:14px}th,td{padding:14px 12px;border-bottom:1px solid #e7edf1;text-align:left;vertical-align:top}th{color:#567}.note{padding:14px 0;border-bottom:1px solid #e7edf1}.note.unseen{background:#f2fffc}
.steps{display:grid;gap:14px;margin:16px 0 10px}.step{display:flex;align-items:center;gap:12px;color:#6b7280}.dot{width:34px;height:34px;border-radius:999px;border:2px solid #cfd9df;display:grid;place-items:center;font-weight:800;background:#fff}.step.complete{color:var(--ink)}.step.complete .dot{border-color:var(--p);background:var(--p);color:#fff}
.chat-toggle{position:fixed;bottom:20px;right:20px;z-index:6;border-radius:999px;box-shadow:var(--shadow)}.chat{position:fixed;right:20px;bottom:82px;width:340px;max-width:calc(100vw - 24px);background:#fff;border:1px solid var(--border);border-radius:18px;box-shadow:var(--shadow);overflow:hidden;z-index:6}.chathead{background:var(--p);color:#fff;padding:14px 16px;font-weight:700}.chatbody{height:300px;overflow:auto;padding:14px;background:#f7fbfb}.bubble{background:#fff;border:1px solid #e0eaef;border-radius:14px;padding:10px 12px;margin-bottom:10px;line-height:1.5}.mine{background:#d9fffb;border-color:#b9f1e8;margin-left:24px}.hidden{display:none}.small{font-size:13px}.helper{margin-top:10px;padding:12px;border-radius:14px;background:#f5fbfb;border:1px dashed #c8e3df}
@media(max-width:900px){.auth,.two{grid-template-columns:1fr}.hero{padding:26px}}@media(max-width:600px){nav{padding:16px}.links{gap:10px}.card{padding:18px}.brand{font-size:18px}}
</style>
</head>
<body>
<nav>
    <a href="/" class="brand">CampusWash</a>
    {% if u %}
    <div class="links">
        {% if u.role=='admin' %}<a href="/admin">Staff dashboard</a>{% else %}<a href="/dashboard">Dashboard</a>
        <a href="/book">Book laundry</a>
        <a href="/orders">My orders</a>
        <a href="/feedback">Feedback</a>
        <a href="/notifications">🔔 Notifications {% if unread %}<span class="pill">{{unread}}</span>{% endif %}</a>
        {% endif %}
        <form method="post" action="/logout"><input type="hidden" name="csrf" value="{{csrf}}"><button class="secondary">Logout</button></form>
    </div>
    {% else %}
    <span class="muted">Fresh clothes. Happy campus.</span>
    {% endif %}
</nav>
<main class="wrap">
    {% for category,msg in get_flashed_messages(with_categories=true) %}<div class="flash {{category}}" role="status">{{msg}}</div>{% endfor %}
    {% macro token() %}<input type="hidden" name="csrf" value="{{csrf}}">{% endmacro %}
    {% macro ordertable(rows,admin=false) %}
    <div class="tablewrap"><table><thead><tr><th>Order</th>{% if admin %}<th>Student / Room</th><th>Payment details</th>{% endif %}<th>Service</th><th>Pickup</th><th>Total</th><th>Status</th><th>Action</th></tr></thead><tbody>
    {% for o in rows %}
    <tr>
        <td>CW-{{'%05d'|format(o.id)}}</td>
        {% if admin %}<td>{{o.name}} / {{o.hostel}} {{o.room}}</td><td>{{o.payment}}</td>{% endif %}
        <td>{{o.service}} · {{o.quantity}} {{services[o.service][1]}}</td>
        <td>{{o.pickup}}<br><span class="muted">{{o.slot}}</span></td>
        <td>₹{{o.amount}}</td>
        <td><span class="pill">{{o.status}}</span></td>
        <td>{% if admin %}{% if o.status in stages[:-1] %}<form method="post" action="/admin/status/{{o.id}}">{{token()}}<button class="secondary">Next: {{stages[stages.index(o.status)+1]}}</button></form>{% else %}Closed{% endif %}{% else %}<a class="btn secondary" href="/track/{{o.id}}">Track</a>{% endif %}</td>
    </tr>
    {% else %}
    <tr><td colspan="{{9 if admin else 7}}">No orders yet.</td></tr>
    {% endfor %}
    </tbody></table></div>
    {% endmacro %}

    {% if page=='auth' %}
    <div class="auth">
        <section class="hero">
            <span class="pill">DESIGNED FOR CAMPUS LIFE</span>
            <h1>Less laundry.<br>More life.</h1>
            <p>Fresh clothes without the hassle. Choose a service, schedule a hostel pickup, and track your laundry from start to finish.</p>
            <div class="grid">
                <div>🧺 Easy booking</div>
                <div>🚚 Hostel pickup</div>
                <div>📍 Order tracking</div>
                <div>💰 Student-friendly rates</div>
            </div>
        </section>
        <section class="card">
            <h2>Welcome to CampusWash</h2>
            <p class="muted">Your fresh start begins here.</p>
            <div class="tabs">
                <a class="{{'active' if mode!='signup' else ''}}" href="/">Login</a>
                <a class="{{'active' if mode=='signup' else ''}}" href="/?mode=signup">Sign up</a>
            </div>
            <form method="post" action="{{'/signup' if mode=='signup' else '/login'}}">
                {{token()}}
                {% if mode=='signup' %}
                <label>Full name</label><input name="name" required maxlength="100" placeholder="Your name">
                {% endif %}
                <label>Email address</label><input name="email" type="email" required placeholder="student@example.com">
                <label>Password</label><input name="password" type="password" required {% if mode=='signup' %}minlength="8"{% endif %} placeholder="Enter password">
                <button style="width:100%">{{'Create account' if mode=='signup' else 'Log in'}} →</button>
            </form>
        </section>
    </div>

    {% elif page=='dashboard' %}
    <section class="hero">
        <span class="pill">YOUR LAUNDRY OVERVIEW</span>
        <h1>Hello, {{u.name}}! 👋</h1>
        <p>Manage bookings, check progress, and keep your laundry routine simple from one place.</p>
        <a class="btn" href="/book">+ Book a laundry service</a>
    </section>
    <div class="grid" style="margin-top:18px">
        <div class="card"><div class="muted">Active orders</div><div class="metric">{{active}}</div></div>
        <div class="card"><div class="muted">Delivered orders</div><div class="metric">{{done}}</div></div>
        <div class="card"><div class="muted">Total order value</div><div class="metric">₹{{spent}}</div></div>
    </div>
    <h2 class="section">Available services</h2>
    <div class="grid">
        {% for s,(p,unit,emoji) in services.items() %}
        <div class="card"><div class="serviceicon">{{emoji}}</div><h3>{{s}}</h3><div class="price">₹{{p}} <span class="muted">/ {{unit}}</span></div><p class="muted">Quick pickup support for students</p><a class="btn secondary" href="{{url_for('book',service=s)}}">Select service</a></div>
        {% endfor %}
    </div>
    <h2 class="section">Recent orders</h2>
    <div class="card">{{ordertable(orders[:5])}}</div>

    {% elif page=='book' %}
    <h1>Book your laundry</h1>
    <p class="muted">Choose a service, set your pickup and complete your booking.</p>
    <div class="two">
        <div class="card">
            <form method="post" action="/book">
                {{token()}}
                <label>Service</label>
                <select name="service" id="service" onchange="estimate()">
                    {% for s,(p,unit,emoji) in services.items() %}
                    <option value="{{s}}" data-price="{{p}}" data-unit="{{unit}}" {% if s==selected %}selected{% endif %}>{{s}} — ₹{{p}}/{{unit}}</option>
                    {% endfor %}
                </select>
                <label id="qtylabel">Quantity</label>
                <input id="quantity" type="number" name="quantity" min="1" max="30" value="1" required oninput="estimate()">
                <label>Hostel / PG name</label>
                <input name="hostel" required maxlength="100" placeholder="e.g. Block A">
                <label>Room number</label>
                <input name="room" required maxlength="30" placeholder="e.g. 203">
                <label>Pickup date</label>
                <input type="date" name="pickup" min="{{today}}" max="{{lastday}}" value="{{today}}" required>
                <label>Pickup time slot</label>
                <select name="slot">{% for s in slots %}<option>{{s}}</option>{% endfor %}</select>
                <label>Payment method</label>
                <select name="payment" id="payment" onchange="togglePaymentFields()">
                    {% for p in payments %}<option>{{p}}</option>{% endfor %}
                </select>
                <div id="onlineBox" class="helper hidden">
                    <strong>Online payment details</strong>
                    <p class="small muted">No actual money is collected. Do not enter real financial details.</p>
                    <label>Online payment mode</label>
                    <select name="online_method" id="online_method" onchange="togglePaymentFields()">
                        {% for m in online_methods %}<option value="{{m}}">{{m}}</option>{% endfor %}
                    </select>
                    <label>Payer name</label>
                    <input name="payer" id="payer" placeholder="Enter payer name" maxlength="100">
                    <div id="upiFields" class="hidden" style="text-align:center;margin-top:16px">
                        <strong>Scan QR code</strong><br>
                        <img width="180" height="180" alt="CampusWash demo QR code" src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAZoAAAGaAQAAAAAefbjOAAADDklEQVR4nO2bzW2kQBCFv9pGmiNIDmBCgQwc0mpD2gwgFGdAH0cCvT10N2DvyfIaZqE4zAw/n6YQparXj24Tn96GH59nwCGHHHLIIYccOidkeasAZoNoZl209CvtmplZd0h4Du0PtZKkERjsJuvqCYa7ZB1gHUGSpPfQfuE5tB9U5e/YQPt7ORxfZDBXgqkSEQzCtHt4Dh0PteNs+nV/mHoAYoV13/JPDj0lVH08MLwK2hEZNTC85hpxTHgO7Q6VjKgFRLD2zdDwOiJABrekHrZO1pPfk0P/ABrMzKwBIMh+vlVYFytoR7COOQ01jgrPob1rxFoA1g6h4f4whvtEriBHhOfQ7hBpVNlqQj1BtJKgnsjH6ryrdeuf/J4c+gpUnvQYBLW0pkU2IGoJCFKfssQz4iJQ/TD1cVEKAEMzG8QqnU2y4qjwHNoNyjWiJ5ReMUJyL6mThBDtGKS+9q5xBWgZfY5ArNDQwCIlVWrGbGrHudLe4Tl0EGQdLCpSsjTcbEB6qwCCzJqQXnP8J/fk0JfGGktzWEVlahN9GmZMm4u9a5waYn36aZDZ1+Xp9+8vyaNUz4iTQxs/oojKsEmQUjzIhcIz4vTQ0jWyJZUcqqV/lBOSerxrXAFausZEsalyZUjVIlWQsTQRrxGnh7Z+xCoqVUztjbJsXUdcAtq42KlGZEURsiHRryXDdcQloE2NSHqyTbkBQEivNNZjriPODxVlCRsdUbrGenbJDc+Is0PbGrE4DuTKkLtGGY4UjeEZcWZo60esHaKvy9SItlQQV5YXgbYzYVZnYqkHqx+RvSrPiLND6d1necUZJhErRKySl62hu8mILxNEw999XgZKVsSY129BPWEds0H9sI2jeVB4Du2vI0bIg0xNvEuBUGbd+qy6S0AfV/AYgGBGQzOKoQMRXyYj3nzd5wUh9WV2TFrg9zOVjNw6rDs4PIe+Hfq4pguYTUNn5VczYtSjrO1xZXkBaONZsvpSq1fVrm7FsmjDdcSZob/XdJUdbT+Ctpc9+T055JBDDjnkkEP7QH8ASbzCo1OLGB0AAAAASUVORK5CYII=">
                        <p class="muted">Scan to view the demonstration code. No real UPI transfer.</p>
                    </div>
                    <div id="cardFields" class="hidden">
                        <label>Card number</label><input value="4242 4242 4242 4242" readonly aria-label="Demo card number">
                        <label>Expiry date</label><input value="12/30" readonly>
                        <label>CVV</label><input value="123" readonly>
                        <p class="small muted">Sample card supplied for checkout practice.</p>
                    </div>
                    <div id="bankFields" class="hidden"><label>Choose bank</label><select id="bank"><option>State Bank of India</option><option>HDFC Bank</option><option>ICICI Bank</option><option>Axis Bank</option></select></div>
                    <label><input id="demoConfirm" type="checkbox" style="width:auto" name="demo_confirm" value="yes"> Confirm payment details</label>
                </div>
                <button>Confirm booking →</button>
            </form>
        </div>
        <aside class="card" style="align-self:start">
            <h2>Order summary</h2>
            <p id="summary" class="muted"></p>
            <p class="price" id="total"></p>
            <p class="muted">Pickup is included. If you choose online payment, the app will show a payment reference in the order details.</p>
        </aside>
    </div>
    <script>
    function estimate(){
        let s=document.getElementById('service').selectedOptions[0],q=Number(document.getElementById('quantity').value)||0;
        document.getElementById('qtylabel').textContent='Quantity ('+s.dataset.unit+')';
        document.getElementById('summary').textContent=s.value+' × '+q+' '+s.dataset.unit;
        document.getElementById('total').textContent='₹'+(q*Number(s.dataset.price));
    }
    function togglePaymentFields(){
        let payment=document.getElementById('payment').value;
        let box=document.getElementById('onlineBox');
        let payer=document.getElementById('payer');
        let online=payment==='Online payment', mode=document.getElementById('online_method').value;
        box.classList.toggle('hidden',!online); payer.required=online;
        document.getElementById('upiFields').classList.toggle('hidden',!online||mode!=='UPI');
        document.getElementById('cardFields').classList.toggle('hidden',!online||mode!=='Card');
        document.getElementById('bankFields').classList.toggle('hidden',!online||mode!=='Net Banking');
        let check=document.getElementById('demoConfirm'); check.required=online; check.disabled=!online; check.checked=false;
    }
    estimate(); togglePaymentFields();
    </script>

    {% elif page=='orders' %}
    <h1>My orders</h1>
    <p class="muted">View all your bookings and open any order for tracking details.</p>
    <div class="card">{{ordertable(orders)}}</div>
    <p><a class="btn" href="/book">+ New booking</a></p>

    {% elif page=='track' %}
    <h1>Track order CW-{{'%05d'|format(o.id)}}</h1>
    <div class="two">
        <section class="card">
            <span class="pill">{{o.status}}</span>
            <h2>Your laundry journey</h2>
            {% if step>=0 %}
            <div class="steps">{% for s in stages %}<div class="step {{'complete' if loop.index0<=step else ''}}"><div class="dot">{{'✓' if loop.index0<=step else loop.index}}</div>{{s}}</div>{% endfor %}</div>
            {% else %}<p>This order was cancelled.</p>{% endif %}
            <p class="muted">Status updates appear when the laundry team processes your order.</p>
            {% if o.status=='Booked' %}<form method="post" action="/cancel/{{o.id}}" onsubmit="return confirm('Cancel this booking?')">{{token()}}<button class="danger">Cancel booking</button></form>{% endif %}
            {% if o.status=='Delivered' %}
            <hr>
            <h3>Rate your experience</h3>
            {% if fb %}<p>{{fb.rating}} / 5 — {{fb.comment}}</p>
            {% else %}
            <form method="post" action="/feedback/{{o.id}}">
                {{token()}}
                <label>Rating</label>
                <select name="rating">{% for n in [5,4,3,2,1] %}<option value="{{n}}">{{n}} / 5</option>{% endfor %}</select>
                <label>Feedback / complaint</label>
                <textarea name="comment" maxlength="1000"></textarea>
                <button>Submit feedback</button>
            </form>
            {% endif %}
            {% endif %}
        </section>
        <aside class="card">
            <h2>Booking details</h2>
            <p>{{o.service}} · {{o.quantity}} {{services[o.service][1]}}</p>
            <p>Pickup: {{o.pickup}}<br>{{o.slot}}</p>
            <p>Location: {{o.hostel}}, room {{o.room}}</p>
            <p>Payment: {{o.payment}}</p>
            <div class="price">₹{{o.amount}}</div>
        </aside>
    </div>
    <p><a href="/orders">← Back to my orders</a></p>

    {% elif page=='feedback' %}
    <h1>Feedback &amp; support</h1>
    <p class="muted">Share a suggestion, report a problem or review a completed laundry order.</p>
    <div class="two"><section class="card"><h2>Write feedback</h2>
    <form method="post" action="/feedback">{{token()}}
    <label>Related order (optional)</label><select name="order_id"><option value="">General feedback / complaint</option>{% for o in eligible %}<option value="{{o.id}}">CW-{{'%05d'|format(o.id)}} — {{o.service}}</option>{% endfor %}</select>
    <label>Rating</label><select name="rating">{% for n in [5,4,3,2,1] %}<option value="{{n}}">{{n}} / 5</option>{% endfor %}</select>
    <label>Your feedback</label><textarea name="comment" maxlength="1000" required placeholder="Tell us about your experience..."></textarea><button>Submit feedback</button></form></section>
    <aside class="card"><h2>Your previous feedback</h2>{% for r in ratings %}<div class="note"><strong>{{r.rating}}/5 · {% if r.order_id %}CW-{{'%05d'|format(r.order_id)}}{% else %}General feedback{% endif %}</strong><p>{{r.comment}}</p></div>{% else %}<p class="muted">No feedback submitted yet.</p>{% endfor %}</aside></div>
    {% elif page=='notifications' %}
    <h1>Notifications</h1>
    <div class="card">
        <form method="post" action="/notifications/read">{{token()}}<button class="secondary">Mark all as read</button></form>
        {% for n in notes %}<div class="note {{'unseen' if not n.seen else ''}}"><strong>{{n.message}}</strong><br><span class="muted">{{n.created}} UTC</span></div>{% else %}<p>No notifications yet.</p>{% endfor %}
    </div>

    {% elif page=='admin' %}
    <h1>Staff dashboard</h1>
    <div class="grid" style="margin-bottom:18px"><div class="card"><div class="muted">Total orders</div><div class="metric">{{orders|length}}</div></div><div class="card"><div class="muted">Delivered</div><div class="metric">{{orders|selectattr('status','equalto','Delivered')|list|length}}</div></div><div class="card"><div class="muted">Awaiting pickup</div><div class="metric">{{orders|selectattr('status','equalto','Booked')|list|length}}</div></div></div>
    <p class="muted">Manage incoming orders and move them through each laundry stage.</p>
    <div class="card">{{ordertable(orders,true)}}</div>
    <h2 class="section">Student feedback</h2>
    <div class="card">{% for r in ratings %}<div class="note"><strong>{{r.name}} · {% if r.order_id %}Order CW-{{'%05d'|format(r.order_id)}}{% else %}General feedback{% endif %} · {{r.rating}}/5</strong><p>{{r.comment}}</p></div>{% else %}No feedback received yet.{% endfor %}</div>
    {% endif %}
</main>
<footer>© 2026 CampusWash · Student Laundry Management System</footer>
{% if u and u.role != 'admin' %}
<button class="chat-toggle" onclick="document.getElementById('chat').classList.toggle('hidden')">💬 Wash Assistant</button>
<section id="chat" class="chat hidden">
    <div class="chathead">Wash Assistant · Smart help bot</div>
    <div id="messages" class="chatbody"><div class="bubble">Hi {{u.name}}! Ask me anything about CampusWash — booking, prices, services, payment, pickup, cancellation, notifications or tracking.</div></div>
    <form id="chatForm" style="padding:12px;background:#fff;display:grid;grid-template-columns:1fr auto;gap:8px">
        {{token()}}
        <input name="message" placeholder="Ask a question..." maxlength="500" required aria-label="Message">
        <button>Send</button>
    </form>
</section>
<script>
document.getElementById('chatForm').addEventListener('submit',async e=>{
    e.preventDefault();
    let f=e.currentTarget,box=document.getElementById('messages'),data=new FormData(f);
    function add(t,cls){let d=document.createElement('div');d.className='bubble '+cls;d.textContent=t;box.appendChild(d);box.scrollTop=box.scrollHeight;}
    add(data.get('message'),'mine');
    f.elements.message.value='';
    try{
        let r=await fetch('/chat',{method:'POST',body:data});
        if(!r.ok)throw Error();
        let j=await r.json();
        add(j.answer,'');
    }catch{
        add('Unable to respond right now. Please reload the page and try again.','');
    }
});
</script>
{% endif %}
</body>
</html>'''


init_db()
if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=False)

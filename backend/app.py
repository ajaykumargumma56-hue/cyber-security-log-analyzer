"""CyberSentinel - Flask backend. Run:  python backend/app.py"""
import csv, functools, io, os, re, secrets, sqlite3, sys
from datetime import datetime, timedelta
from xml.sax.saxutils import escape as xesc
from flask import (Flask, Response, abort, flash, g, jsonify, redirect, render_template, request, session, url_for)
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from ml.detector import analyze, parse_file          # noqa: E402
from ml.sample import make_sample                    # noqa: E402

DB = os.path.join(ROOT, 'database', 'app.db')
KEYF = os.path.join(ROOT, 'database', '.secret_key')
if not os.path.exists(KEYF):
    with open(KEYF, 'w') as f: f.write(secrets.token_hex(32))
app = Flask(__name__, template_folder=os.path.join(ROOT, 'frontend', 'templates'),
            static_folder=os.path.join(ROOT, 'frontend', 'static'))
app.config.update(SECRET_KEY=open(KEYF).read().strip(), MAX_CONTENT_LENGTH=5 * 1024 * 1024,
                  SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax',
                  PERMANENT_SESSION_LIFETIME=timedelta(hours=2))
ALLOWED = {'txt', 'csv', 'json'}


# ---------- database ----------
def db():
    if 'db' not in g:
        g.db = sqlite3.connect(DB); g.db.row_factory = sqlite3.Row; g.db.execute('PRAGMA foreign_keys=ON')
    return g.db


@app.teardown_appcontext
def close_db(_):
    d = g.pop('db', None)
    if d: d.close()


def init_db():
    c = sqlite3.connect(DB)
    c.executescript(open(os.path.join(ROOT, 'database', 'schema.sql')).read()); c.commit(); c.close()


# ---------- security ----------
@app.before_request
def csrf_guard():
    if 'csrf' not in session: session['csrf'] = secrets.token_hex(16)
    if request.method == 'POST':
        t = request.headers.get('X-CSRF-Token') or request.form.get('csrf_token') or ''
        if not secrets.compare_digest(t, session['csrf']): abort(400, 'Invalid or missing CSRF token. Refresh the page.')


@app.after_request
def headers(r):
    r.headers['X-Content-Type-Options'] = 'nosniff'; r.headers['X-Frame-Options'] = 'DENY'
    r.headers['Referrer-Policy'] = 'same-origin'
    r.headers['Content-Security-Policy'] = ("default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; "
                                            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data:; "
                                            "font-src 'self' https://cdn.jsdelivr.net; frame-ancestors 'none'")
    return r


def login_required(f):
    @functools.wraps(f)
    def w(*a, **k):
        if 'uid' not in session:
            if request.path.startswith('/api/'): return jsonify(error='Please log in.'), 401
            flash('Please log in to continue.', 'warning'); return redirect(url_for('login'))
        return f(*a, **k)
    return w


@app.errorhandler(Exception)
def on_error(e):
    code = e.code if isinstance(e, HTTPException) else 500
    msg = 'File too large (max 5 MB).' if code == 413 else (e.description if code != 500 else 'Internal server error.')
    if code == 500: app.logger.exception(e)
    if request.path.startswith('/api/'): return jsonify(error=msg), code
    return render_template('error.html', code=code, msg=msg, page='error'), code


# ---------- pages ----------
def page(tpl, **kw): return render_template(tpl, page=tpl.split('.')[0], **kw)


@app.route('/')
def home(): return page('home.html')


@app.route('/about')
def about(): return page('about.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        u, e, p = request.form.get('username', '').strip(), request.form.get('email', '').strip().lower(), request.form.get('password', '')
        err = None
        if not re.fullmatch(r'[A-Za-z0-9_]{3,30}', u): err = 'Username: 3-30 letters, digits or underscores.'
        elif not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', e) or len(e) > 120: err = 'Enter a valid email address.'
        elif len(p) < 8 or not re.search(r'[A-Za-z]', p) or not re.search(r'\d', p): err = 'Password needs 8+ characters with letters and digits.'
        if not err:
            try:
                db().execute('INSERT INTO users(username,email,password_hash) VALUES(?,?,?)', (u, e, generate_password_hash(p)))
                db().commit(); flash('Account created. Please log in.', 'success'); return redirect(url_for('login'))
            except sqlite3.IntegrityError: err = 'Username or email already registered.'
        flash(err, 'danger')
    return render_template('auth.html', mode='register', page='auth')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        ident = request.form.get('username', '').strip()
        u = db().execute('SELECT * FROM users WHERE username=? OR email=?', (ident, ident.lower())).fetchone()
        if u and check_password_hash(u['password_hash'], request.form.get('password', '')):
            session.clear(); session['uid'], session['name'] = u['id'], u['username']; session.permanent = True
            return redirect(url_for('dashboard'))
        flash('Invalid username or password.', 'danger')
    return render_template('auth.html', mode='login', page='auth')


@app.route('/logout', methods=['POST'])
def logout():
    session.clear(); return redirect(url_for('home'))


for _n in ('dashboard', 'upload', 'threats', 'alerts'):
    app.add_url_rule(f'/{_n}', _n, login_required(lambda _n=_n: page(f'{_n}.html')))


@app.route('/reports')
@login_required
def reports():
    rows = db().execute('SELECT * FROM analyses WHERE user_id=? ORDER BY id DESC', (session['uid'],)).fetchall()
    return page('reports.html', analyses=rows)


# ---------- analysis helpers ----------
def run_analysis(name, raw):
    ext = name.rsplit('.', 1)[-1].lower()
    res = analyze(parse_file(name, raw)); s = res['summary']; d = db()
    aid = d.execute('INSERT INTO analyses(user_id,filename,file_type,file_size,total,normal,suspicious,critical,model) VALUES(?,?,?,?,?,?,?,?,?)',
                    (session['uid'], name, ext.upper(), len(raw), s['total'], s['normal'], s['suspicious'], s['critical'], res['model'])).lastrowid
    d.executemany('INSERT INTO logs(analysis_id,ts,ip,account,event,status,message,label,score,category,severity) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                  [(aid, l['ts'], l['ip'], l['account'], l['event'], l['status'], l['message'], l['label'], l['score'], l['category'], l['severity']) for l in res['logs']])
    d.executemany('INSERT INTO alerts(analysis_id,alert_id,ts,ip,event_type,severity,count,description,action) VALUES(?,?,?,?,?,?,?,?,?)',
                  [(aid, f"ALR-{aid:04d}-{a['n']:03d}", a['ts'], a['ip'], a['event_type'], a['severity'], a['count'], a['description'], a['action']) for a in res['alerts']])
    d.commit()
    return dict(id=aid, filename=name, type=ext.upper(), size=len(raw), model=res['model'], **s, alerts=len(res['alerts']))


def current():
    a = request.args.get('a', type=int)
    q, args = ('SELECT * FROM analyses WHERE id=? AND user_id=?', (a, session['uid'])) if a else \
              ('SELECT * FROM analyses WHERE user_id=? ORDER BY id DESC LIMIT 1', (session['uid'],))
    row = db().execute(q, args).fetchone()
    if a and not row: abort(404, 'Analysis not found.')
    return row


def rows(sql, args=()): return [dict(r) for r in db().execute(sql, args).fetchall()]


# ---------- API ----------
@app.post('/api/upload')
@login_required
def api_upload():
    f = request.files.get('file')
    if not f or not f.filename: return jsonify(error='No file selected.'), 400
    name = secure_filename(f.filename)
    if '.' not in name or name.rsplit('.', 1)[-1].lower() not in ALLOWED: return jsonify(error='Only .txt, .csv and .json files are allowed.'), 400
    raw = f.read()
    if not raw.strip(): return jsonify(error='The file is empty.'), 400
    if b'\x00' in raw[:4096]: return jsonify(error='Binary files are not accepted.'), 400
    try: return jsonify(run_analysis(name, raw))        # content is only parsed as data, never executed
    except ValueError as e: return jsonify(error=str(e)), 400


@app.post('/api/sample')
@login_required
def api_sample(): return jsonify(run_analysis('sample_logs.csv', make_sample()))


@app.get('/api/summary')
@login_required
def api_summary():
    a = current()
    if not a: return jsonify(empty=True)
    aid = a['id']
    days = db().execute('SELECT COUNT(DISTINCT substr(ts,1,10)) FROM logs WHERE analysis_id=?', (aid,)).fetchone()[0]
    n = 10 if days > 1 else 13
    ips = rows("SELECT ip,COUNT(*) events,SUM(label='Suspicious') suspicious,ROUND(MAX(score),1) risk FROM logs WHERE analysis_id=? GROUP BY ip ORDER BY suspicious DESC, risk DESC LIMIT 10", (aid,))
    for i in ips: i['threat'] = 'High' if i['suspicious'] >= 5 else 'Medium' if i['suspicious'] else 'Low'
    return jsonify(analysis=dict(a),
        categories=rows("SELECT category,COUNT(*) n FROM logs WHERE analysis_id=? AND category!='' GROUP BY category ORDER BY n DESC", (aid,)),
        timeline=rows(f"SELECT substr(ts,1,{n}) b,SUM(label='Normal') normal,SUM(label='Suspicious') suspicious FROM logs WHERE analysis_id=? GROUP BY b ORDER BY b", (aid,)),
        severity={r['severity']: r['c'] for r in rows('SELECT severity,SUM(count) c FROM alerts WHERE analysis_id=? GROUP BY severity', (aid,))},
        recent=rows("SELECT ts,ip,category,severity FROM logs WHERE analysis_id=? AND label='Suspicious' ORDER BY ts DESC LIMIT 8", (aid,)),
        top_ips=ips)


@app.get('/api/logs')
@login_required
def api_logs():
    a = current()
    if not a: return jsonify(rows=[], total=0, page=1, pages=1)
    w, args = ['analysis_id=?'], [a['id']]
    q = request.args.get('q', '').strip()[:100]
    if q:
        like = '%' + q.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'
        w.append("(ip LIKE ? ESCAPE '\\' OR account LIKE ? ESCAPE '\\' OR event LIKE ? ESCAPE '\\' OR message LIKE ? ESCAPE '\\')"); args += [like] * 4
    if request.args.get('label') in ('Normal', 'Suspicious'): w.append('label=?'); args.append(request.args['label'])
    where = ' AND '.join(w); per = max(1, min(request.args.get('per', 20, type=int) or 20, 100)); pg = max(request.args.get('page', 1, type=int) or 1, 1)
    total = db().execute(f'SELECT COUNT(*) FROM logs WHERE {where}', args).fetchone()[0]
    order = 'score DESC, ts DESC' if request.args.get('sort') == 'score' else 'ts DESC, id DESC'
    data = rows(f'SELECT id,ts,ip,account,event,status,label,score,category,severity FROM logs WHERE {where} ORDER BY {order} LIMIT ? OFFSET ?', args + [per, (pg - 1) * per])
    return jsonify(rows=data, total=total, page=pg, pages=max(1, -(-total // per)))


@app.get('/api/log/<int:lid>')
@login_required
def api_log(lid):
    r = db().execute('SELECT l.* FROM logs l JOIN analyses a ON a.id=l.analysis_id WHERE l.id=? AND a.user_id=?', (lid, session['uid'])).fetchone()
    if not r: abort(404, 'Log not found.')
    return jsonify(dict(r))


@app.get('/api/alerts')
@login_required
def api_alerts():
    a = current()
    if not a: return jsonify(rows=[])
    w, args = 'analysis_id=?', [a['id']]
    if request.args.get('severity') in ('Low', 'Medium', 'High', 'Critical'): w += ' AND severity=?'; args.append(request.args['severity'])
    return jsonify(rows=rows(f"SELECT * FROM alerts WHERE {w} ORDER BY CASE severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 ELSE 1 END DESC, ts", args))


# ---------- reports ----------
def owned(aid):
    a = db().execute('SELECT * FROM analyses WHERE id=? AND user_id=?', (aid, session['uid'])).fetchone()
    if not a: abort(404, 'Analysis not found.')
    return a


def safe_cell(v):                                       # neutralise CSV/Excel formula injection
    v = '' if v is None else str(v)
    return "'" + v if v[:1] in '=+-@\t\r' else v


@app.get('/reports/download/<int:aid>/<fmt>')
@login_required
def download(aid, fmt):
    a = owned(aid)
    if fmt == 'csv':
        out = io.StringIO(); w = csv.writer(out)
        w.writerow(['timestamp', 'ip', 'account', 'event', 'status', 'message', 'label', 'anomaly_score', 'category', 'severity'])
        for r in db().execute('SELECT ts,ip,account,event,status,message,label,score,category,severity FROM logs WHERE analysis_id=? ORDER BY ts', (aid,)):
            w.writerow([safe_cell(x) for x in r])
        return Response(out.getvalue(), mimetype='text/csv', headers={'Content-Disposition': f'attachment; filename=report_{aid}.csv'})
    if fmt == 'pdf':
        return Response(build_pdf(a, rows('SELECT * FROM alerts WHERE analysis_id=? ORDER BY id', (aid,)),
                                  rows("SELECT category,COUNT(*) n FROM logs WHERE analysis_id=? AND category!='' GROUP BY category", (aid,))),
                        mimetype='application/pdf', headers={'Content-Disposition': f'attachment; filename=report_{aid}.pdf'})
    abort(404)


def build_pdf(a, alerts, cats):
    from reportlab.graphics.charts.piecharts import Pie
    from reportlab.graphics.shapes import Drawing
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    st = getSampleStyleSheet(); small = st['BodyText'].clone('s', fontSize=7, leading=9)
    buf = io.BytesIO(); doc = SimpleDocTemplate(buf, pagesize=A4, title='Log Analysis Report', leftMargin=30, rightMargin=30)
    E = [Paragraph('CyberSentinel - Log Analysis Report', st['Title']),
         Paragraph(f"File: {xesc(a['filename'])} ({a['file_type']}) | Analyzed: {a['created_at']} UTC | Model: {xesc(a['model'])}", st['Normal']), Spacer(1, 12)]
    t = Table([['Total logs', 'Normal', 'Suspicious', 'Critical events'], [a['total'], a['normal'], a['suspicious'], a['critical']]], colWidths=[120] * 4)
    t.setStyle(TableStyle([('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0b1a2e')), ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                           ('ALIGN', (0, 0), (-1, -1), 'CENTER'), ('GRID', (0, 0), (-1, -1), .5, colors.grey)]))
    E += [t, Spacer(1, 14)]
    if a['total']:
        dr = Drawing(400, 150); p = Pie(); p.x, p.y, p.width, p.height = 120, 10, 130, 130
        p.data = [max(a['normal'], 0), a['suspicious']]; p.labels = ['Normal', 'Suspicious']
        p.slices[0].fillColor = colors.HexColor('#16c784'); p.slices[1].fillColor = colors.HexColor('#ff3b5c'); dr.add(p); E.append(dr)
    if cats:
        E += [Paragraph('Threat categories', st['Heading2']), Table([['Category', 'Events']] + [[c['category'], c['n']] for c in cats], colWidths=[250, 80])]
    E += [Spacer(1, 10), Paragraph('Security alerts', st['Heading2'])]
    sev = {'Critical': '#ff3b5c', 'High': '#ff8a3d', 'Medium': '#d9a300', 'Low': '#1e90ff'}
    data = [['ID', 'Time', 'Source IP', 'Type', 'Severity', 'Description / Recommended action']]
    for x in alerts[:60]:
        data.append([Paragraph(xesc(str(v)), small) for v in (x['alert_id'], x['ts'], x['ip'], x['event_type'], x['severity'])] +
                    [Paragraph(xesc(x['description']) + '<br/><b>Action:</b> ' + xesc(x['action']), small)])
    t = Table(data, colWidths=[35, 70, 65, 75, 45, 245], repeatRows=1)
    ts = [('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0b1a2e')), ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
          ('GRID', (0, 0), (-1, -1), .3, colors.grey), ('VALIGN', (0, 0), (-1, -1), 'TOP'), ('FONTSIZE', (0, 0), (-1, 0), 8)]
    for i, x in enumerate(alerts[:60], 1): ts.append(('BACKGROUND', (4, i), (4, i), colors.HexColor(sev[x['severity']])))
    t.setStyle(TableStyle(ts)); E.append(t if alerts else Paragraph('No alerts - no suspicious activity detected.', st['Normal']))
    doc.build(E); return buf.getvalue()


if __name__ == '__main__':
    init_db()
    app.run(host='127.0.0.1', port=5000, debug=False)

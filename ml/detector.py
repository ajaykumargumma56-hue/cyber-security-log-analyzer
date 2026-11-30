"""Log parsing + threat detection: Isolation Forest (unsupervised anomaly detection)
combined with a transparent rule engine for known attack patterns."""
import csv, io, json, re, ipaddress
from datetime import datetime, timedelta
import numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

MAX_RECORDS = 50000
IP_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
TS_RE = re.compile(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}')
SYS_RE = re.compile(r'\b([A-Z][a-z]{2})\s+(\d{1,2})\s(\d{2}:\d{2}:\d{2})')
USER_RE = re.compile(r'(?:user(?:name)?|for(?: invalid user)?)[=: ]+([\w.@-]+)', re.I)
STATUS_RE = re.compile(r'\b([1-5]\d{2})\b')
SQLI = re.compile(r"(?:union\s+select|or\s+1=1|'\s*or\s*'|drop\s+table|sleep\(|<script|%27|%3cscript|\.\./|\.\.%2f)", re.I)
SENS = re.compile(r'(?:/etc/passwd|/etc/shadow|cmd\.exe|wp-admin|wp-login|\.env\b|phpmyadmin|\.git/|/admin)', re.I)
FAIL = re.compile(r'fail|invalid|denied|unauthori[sz]ed|incorrect|error', re.I)
OK = re.compile(r'success|accepted|logged in|authenticated', re.I)
LOGIN = re.compile(r'login|auth|ssh|password|sign.?in', re.I)
ALIASES = {
    'timestamp': ['timestamp', 'time', 'date', 'datetime', '@timestamp'],
    'ip': ['ip', 'src_ip', 'source_ip', 'ip_address', 'remote_addr', 'client_ip'],
    'user': ['user', 'username', 'account'],
    'event': ['event', 'event_type', 'action', 'type'],
    'status': ['status', 'status_code', 'result', 'code'],
    'message': ['message', 'msg', 'description', 'request', 'path', 'url', 'log'],
}
RANK = {'Low': 1, 'Medium': 2, 'High': 3, 'Critical': 4}
INFO = {
    'Brute Force': ('Repeated failed logins from one source in a short period.',
                    'Block/rate-limit the IP, enforce account lockout and MFA, review targeted accounts.'),
    'Credential Stuffing': ('One source tried many different accounts and failed repeatedly.',
                            'Block the IP, force password resets for targeted accounts, enable MFA and CAPTCHA.'),
    'Account Compromise': ('A successful login followed many failures from the same source.',
                           'Disable the account, reset credentials, revoke sessions and investigate the activity.'),
    'Injection Attempt': ('Request contains SQL injection / XSS / traversal patterns.',
                          'Block the source, enable a WAF, validate input and use parameterised queries.'),
    'Sensitive Path Probe': ('Access attempts to sensitive files or admin endpoints.',
                             'Restrict admin paths by IP/VPN, remove exposed files and monitor the source.'),
    'Off-Hours Login': ('Successful login outside normal hours (22:00-06:00).',
                        'Confirm with the account owner and review session activity.'),
    'Anomalous Activity': ('Isolation Forest flagged this event as statistically unusual.',
                           'Review the event context and correlate with other logs.'),
}


def _pick(d, key):
    low = {str(k).lower(): v for k, v in d.items()}
    for a in ALIASES[key]:
        if low.get(a) not in (None, ''):
            return str(low[a])
    return ''


def _ts(v):
    t = pd.to_datetime(v, errors='coerce', utc=True) if v else pd.NaT
    return None if pd.isna(t) else t.tz_convert(None).to_pydatetime()


def _text_ts(line):
    m = TS_RE.search(line)
    if m:
        return m.group(0)
    m = SYS_RE.search(line)
    return f"{datetime.now().year} {m[1]} {m[2]} {m[3]}" if m else ''


def normalize(d, i, base):
    msg, ev, st = _pick(d, 'message'), _pick(d, 'event'), _pick(d, 'status')
    ip, user = _pick(d, 'ip'), _pick(d, 'user')
    blob = f"{ev} {st} {msg}"
    if not ip:
        m = IP_RE.search(blob); ip = m.group(0) if m else 'unknown'
    if not user:
        m = USER_RE.search(blob); user = m.group(1) if m else '-'
    # Keep only valid IPv4/IPv6 addresses in the source-IP field.
    try:
        ip = str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        ip = 'unknown'
    clean = TS_RE.sub('', IP_RE.sub('', f"{st} {msg}"))
    sm = STATUS_RE.search(clean)
    code = int(st) if st.isdigit() and len(st) == 3 else (int(sm.group(1)) if sm else 0)
    is_login = bool(LOGIN.search(blob))
    failed = (is_login and bool(FAIL.search(blob))) or code == 401
    success = is_login and bool(OK.search(blob)) and not FAIL.search(blob)
    if failed: event = 'LOGIN_FAILED'
    elif success: event = 'LOGIN_SUCCESS'
    elif ev: event = re.sub(r'\W+', '_', ev.upper())[:30]
    elif re.search(r'\b(GET|POST|PUT|DELETE|HEAD)\b', msg): event = 'HTTP_REQUEST'
    else: event = 'SYSTEM_EVENT'
    return dict(ts=_ts(_pick(d, 'timestamp')) or base + timedelta(seconds=i), ip=ip[:45], account=user[:60],
                event=event, status=code, message=msg[:500], failed=int(failed), success=int(success))


def parse_file(name, raw):
    ext = name.rsplit('.', 1)[-1].lower()
    text = raw.decode('utf-8-sig', errors='replace')
    if ext == 'txt':
        items = [{'timestamp': _text_ts(l), 'message': l.strip()} for l in text.splitlines() if l.strip()]
    elif ext == 'csv':
        items = list(csv.DictReader(io.StringIO(text)))
    elif ext == 'json':
        try:
            data = json.loads(text)
        except json.JSONDecodeError as e:
            raise ValueError(f'Invalid JSON: {e.msg} (line {e.lineno}).')
        if isinstance(data, dict):
            data = next((data[k] for k in ('logs', 'events', 'records', 'data') if isinstance(data.get(k), list)), [data])
        if not isinstance(data, list):
            raise ValueError('JSON must be a list of log objects.')
        items = [x if isinstance(x, dict) else {'message': str(x)} for x in data]
    else:
        raise ValueError('Unsupported file type.')
    if not items:
        raise ValueError('No log entries found in the file.')
    if len(items) > MAX_RECORDS:
        raise ValueError(f'Too many entries (max {MAX_RECORDS}).')
    base = datetime.now() - timedelta(seconds=len(items))
    return [normalize(d, i, base) for i, d in enumerate(items)]


def analyze(records):
    df = pd.DataFrame(records)
    df['ts'] = pd.to_datetime(df['ts'])
    df['hour'] = df.ts.dt.hour
    df['off'] = ((df.hour < 6) | (df.hour >= 22)).astype(int)
    blob = df.event + ' ' + df.message
    df['inj'] = blob.str.contains(SQLI).astype(int)
    df['sens'] = blob.str.contains(SENS).astype(int)
    df['bad'] = (df.status >= 400).astype(int)
    g = df.groupby('ip')
    df['ip_total'] = g.ip.transform('size')
    df['ip_fail'] = g.failed.transform('sum')
    df['ip_users'] = g.account.transform('nunique')
    df['burst'] = df.groupby(['ip', df.ts.dt.floor('min')]).ip.transform('size')
    # failed logins from one IP inside a 10-minute window (peak per IP) - separates attacks from occasional typos
    df['ip_peak'] = df.groupby(['ip', df.ts.dt.floor('10min')]).failed.transform('sum').groupby(df.ip).transform('max')

    feats = ['hour', 'off', 'failed', 'success', 'inj', 'sens', 'bad', 'ip_total', 'ip_fail', 'ip_peak', 'ip_users', 'burst']
    if len(df) >= 20:
        X = StandardScaler().fit_transform(df[feats].astype(float).values)
        iso = IsolationForest(n_estimators=200, contamination=0.05, random_state=42).fit(X)
        raw = -iso.score_samples(X)
        df['score'] = (raw - raw.min()) / (raw.max() - raw.min() + 1e-9) * 100
        df['anom'] = (iso.predict(X) == -1) & (df.score >= 70)
        model = 'Isolation Forest (200 trees, contamination 5%) + rule engine'
    else:
        df['score'], df['anom'] = 0.0, False
        model = 'Rule engine only (fewer than 20 logs - too few for Isolation Forest)'

    cats, sevs = [], []
    for r in df.itertuples():
        c = s = ''
        if r.inj: c, s = 'Injection Attempt', 'High'
        elif r.success and r.ip_peak >= 8: c, s = 'Account Compromise', 'Critical'
        elif r.failed and r.ip_users >= 4 and r.ip_peak >= 6: c, s = 'Credential Stuffing', 'Critical'
        elif r.failed and r.ip_peak >= 5: c, s = 'Brute Force', 'Critical' if r.ip_peak >= 20 else 'High'
        elif r.sens: c, s = 'Sensitive Path Probe', 'Medium'
        elif r.success and r.off: c, s = 'Off-Hours Login', 'Low'
        elif r.anom: c, s = 'Anomalous Activity', 'Medium'
        cats.append(c); sevs.append(s)
    df['category'], df['severity'] = cats, sevs
    df['label'] = np.where(df.category != '', 'Suspicious', 'Normal')
    df = df.sort_values('ts').reset_index(drop=True)

    alerts = []
    for (ip, cat), sub in df[df.category != ''].groupby(['ip', 'category']):
        sev = max(sub.severity, key=RANK.get)
        users = sorted(set(sub.account) - {'-'})[:3]
        desc, action = INFO[cat]
        extra = f" {len(sub)} event(s) from {ip}" + (f"; accounts: {', '.join(users)}" if users else '') + f"; peak anomaly score {sub.score.max():.0f}."
        alerts.append(dict(ts=sub.ts.min().strftime('%Y-%m-%d %H:%M:%S'), ip=ip, event_type=cat, severity=sev,
                           count=len(sub), description=desc + extra, action=action))
    alerts.sort(key=lambda a: (-RANK[a['severity']], a['ts']))
    for n, a in enumerate(alerts, 1):
        a['n'] = n

    out = df[['ts', 'ip', 'account', 'event', 'status', 'message', 'label', 'score', 'category', 'severity']].copy()
    out['ts'] = out.ts.dt.strftime('%Y-%m-%d %H:%M:%S')
    out['score'] = out.score.round(1)
    return dict(logs=out.to_dict('records'), alerts=alerts, model=model,
                summary=dict(total=len(df), normal=int((df.label == 'Normal').sum()),
                             suspicious=int((df.label == 'Suspicious').sum()),
                             critical=int((df.severity == 'Critical').sum())))

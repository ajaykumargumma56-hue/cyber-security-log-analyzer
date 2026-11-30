"""Deterministic demo log generator (normal traffic + simulated attacks)."""
import csv, io, json, random
from datetime import datetime, timedelta

COLS = ['timestamp', 'ip', 'user', 'event', 'status', 'message']


def make_rows():
    R = random.Random(7)
    base = datetime(2026, 11, 22)
    rows = []

    def add(t, ip, user, ev, st, msg):
        rows.append([t.strftime('%Y-%m-%d %H:%M:%S'), ip, user, ev, st, msg])
    users = ['alice', 'bob', 'carol', 'dave', 'erin', 'frank']
    ips = {u: f'192.168.1.{10 + i}' for i, u in enumerate(users)}
    paths = ['/dashboard', '/api/data', '/profile', '/reports', '/settings', '/home']
    for day in range(5):
        for _ in range(90):
            u = R.choice(users)
            t = base + timedelta(days=day, hours=R.randint(7, 20), minutes=R.randint(0, 59), seconds=R.randint(0, 59))
            k = R.random()
            if k < .2: add(t, ips[u], u, 'LOGIN_SUCCESS', 200, f'Accepted password for {u} via web')
            elif k < .24: add(t, ips[u], u, 'LOGIN_FAILED', 401, f'Failed password for {u} (typo)')
            else: add(t, ips[u], u, 'HTTP_REQUEST', R.choice([200, 200, 200, 304, 404]), f'GET {R.choice(paths)} HTTP/1.1')
    t = base + timedelta(days=3, hours=2, minutes=14)            # brute force then success
    for i in range(28):
        add(t + timedelta(seconds=6 * i), '203.0.113.45', 'admin', 'LOGIN_FAILED', 401, 'Failed password for admin via ssh')
    add(t + timedelta(seconds=190), '203.0.113.45', 'admin', 'LOGIN_SUCCESS', 200, 'Accepted password for admin via ssh')
    t = base + timedelta(days=4, hours=13, minutes=5)            # credential stuffing
    for i, u in enumerate(['root', 'test', 'guest', 'oracle', 'ubuntu', 'postgres', 'jenkins', 'git', 'ftp', 'support']):
        for j in range(2):
            add(t + timedelta(seconds=9 * (2 * i + j)), '198.51.100.23', u, 'LOGIN_FAILED', 401, f'Failed password for invalid user {u}')
    t = base + timedelta(days=4, hours=16, minutes=40)           # injection
    for i, p in enumerate(["/search?q=' OR 1=1 --", '/products?id=1 UNION SELECT user,pass FROM users',
                           '/comment?text=<script>alert(1)</script>', '/file?name=../../etc/passwd']):
        add(t + timedelta(seconds=20 * i), '192.0.2.77', '-', 'HTTP_REQUEST', 400, f'GET {p} HTTP/1.1')
    t = base + timedelta(days=2, hours=11)                       # sensitive path probing
    for i, p in enumerate(['/wp-admin', '/.env', '/phpmyadmin', '/admin', '/.git/config']):
        add(t + timedelta(seconds=15 * i), '45.33.32.156', '-', 'HTTP_REQUEST', 403, f'GET {p} HTTP/1.1')
    add(base + timedelta(days=1, hours=3, minutes=12), '192.168.1.14', 'erin', 'LOGIN_SUCCESS', 200, 'Accepted password for erin via vpn')
    rows.sort(key=lambda r: r[0])
    return rows


def make_sample():
    buf = io.StringIO(); w = csv.writer(buf); w.writerow(COLS); w.writerows(make_rows())
    return buf.getvalue().encode()


if __name__ == '__main__':
    rows = make_rows()
    open('sample_data/sample_logs.csv', 'wb').write(make_sample())
    json.dump([dict(zip(COLS, r)) for r in rows], open('sample_data/sample_logs.json', 'w'), indent=1)
    with open('sample_data/sample_logs.txt', 'w') as f:
        for t, ip, u, ev, st, msg in rows:
            f.write(f'{t} {ip} user={u} {ev} {st} {msg}\n')

CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS analyses(
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id),
  filename TEXT, file_type TEXT, file_size INTEGER, total INTEGER, normal INTEGER, suspicious INTEGER,
  critical INTEGER, model TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS logs(
  id INTEGER PRIMARY KEY AUTOINCREMENT, analysis_id INTEGER NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
  ts TEXT, ip TEXT, account TEXT, event TEXT, status INTEGER, message TEXT, label TEXT, score REAL,
  category TEXT, severity TEXT);
CREATE INDEX IF NOT EXISTS idx_logs_a ON logs(analysis_id, ts);
CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY AUTOINCREMENT, analysis_id INTEGER NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
  alert_id TEXT, ts TEXT, ip TEXT, event_type TEXT, severity TEXT, count INTEGER, description TEXT, action TEXT);
CREATE INDEX IF NOT EXISTS idx_alerts_a ON alerts(analysis_id);

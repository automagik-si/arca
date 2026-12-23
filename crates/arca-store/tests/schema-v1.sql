-- arca.db as the first Arca in an Arca OS 2 image made it. Never edit this file: such a machine can still start that Arca.
CREATE TABLE series (id INTEGER PRIMARY KEY, name TEXT NOT NULL, labels TEXT NOT NULL, kind TEXT NOT NULL,
    UNIQUE (name, labels));
CREATE TABLE points (tier INTEGER NOT NULL, at INTEGER NOT NULL, series_id INTEGER NOT NULL REFERENCES series (id),
    avg REAL NOT NULL, min REAL NOT NULL, max REAL NOT NULL, PRIMARY KEY (tier, at, series_id)) WITHOUT ROWID;
CREATE TABLE alert_events (seq INTEGER PRIMARY KEY AUTOINCREMENT, alert_id INTEGER NOT NULL, rule TEXT NOT NULL,
    severity TEXT NOT NULL, state TEXT NOT NULL, labels TEXT NOT NULL, value REAL, threshold REAL,
    started_at INTEGER NOT NULL, resolved_at INTEGER, reason TEXT, at INTEGER NOT NULL);
CREATE INDEX alert_events_alert ON alert_events (alert_id);
CREATE TABLE meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
PRAGMA user_version = 1;

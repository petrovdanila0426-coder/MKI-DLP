PRAGMA application_id=1296783687;
PRAGMA user_version=64;
CREATE TABLE users (
 id INTEGER PRIMARY KEY, login TEXT NOT NULL UNIQUE,
 role TEXT NOT NULL CHECK(role IN ('admin','operator')),
 salt BLOB NOT NULL, iterations INTEGER NOT NULL CHECK(iterations>0), password_hash BLOB NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, last_login TEXT
);
CREATE TABLE data_types (
 code TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL UNIQUE,
 severity INTEGER NOT NULL CHECK(severity BETWEEN 1 AND 100)
);
CREATE TABLE templates (
 code TEXT PRIMARY KEY NOT NULL, type_id TEXT NOT NULL REFERENCES data_types(code),
 pattern TEXT NOT NULL,
 builtin INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(pattern)
);
CREATE TABLE inspections (
 id TEXT PRIMARY KEY NOT NULL, user_id INTEGER NOT NULL REFERENCES users(id),
 name TEXT NOT NULL, sha256 TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 status TEXT NOT NULL, encrypted INTEGER NOT NULL, score INTEGER CHECK(score BETWEEN 0 AND 100),
 level TEXT, action TEXT NOT NULL, reason TEXT NOT NULL, version_id TEXT NOT NULL,
 engine TEXT NOT NULL, config TEXT NOT NULL, omissions TEXT NOT NULL, groups_json TEXT NOT NULL
);
CREATE INDEX inspection_owner ON inspections(user_id,created_at);
CREATE TABLE findings (
 id INTEGER PRIMARY KEY, inspection_id TEXT NOT NULL REFERENCES inspections(id),
 type TEXT NOT NULL REFERENCES data_types(code), rule_code TEXT NOT NULL,
 masked_value TEXT NOT NULL, location TEXT NOT NULL, evidence TEXT NOT NULL,
 score INTEGER NOT NULL CHECK(score BETWEEN 0 AND 100), confidence INTEGER CHECK(confidence BETWEEN 0 AND 100),
 review INTEGER NOT NULL, span_length INTEGER
);
CREATE INDEX finding_report ON findings(inspection_id);
CREATE TABLE audit_log (
 id INTEGER PRIMARY KEY, time TEXT NOT NULL, actor TEXT NOT NULL, event TEXT NOT NULL,
 object TEXT NOT NULL, previous_hash TEXT NOT NULL, entry_hash TEXT NOT NULL
);
CREATE TABLE quarantine (
 inspection_id TEXT PRIMARY KEY NOT NULL REFERENCES inspections(id),
 kind TEXT NOT NULL CHECK(kind IN ('TEXT','FILE')),
 state TEXT NOT NULL CHECK(state IN ('WAIT','ALLOW','DENY','CLEAN','DELETED','ISSUED')),
 storage TEXT NOT NULL CHECK(storage IN ('INPUT','COPY','MOVING','MOVED')),
 payload BLOB,
 approval BLOB,
 decided_by INTEGER REFERENCES users(id),
 comment TEXT NOT NULL DEFAULT '',
 updated TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 CHECK((state IN ('DELETED','ISSUED')) = (payload IS NULL)),
 CHECK((state IN ('ALLOW','CLEAN')) = (approval IS NOT NULL))
);
CREATE INDEX quarantine_state ON quarantine(state,updated);
CREATE TABLE user_tables (
 name TEXT PRIMARY KEY NOT NULL,
 purpose TEXT NOT NULL CHECK(purpose IN ('reference','password','phrase')),
 columns_json TEXT NOT NULL
);

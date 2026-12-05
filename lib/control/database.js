import { DatabaseSync } from 'node:sqlite';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS operators (
  id TEXT PRIMARY KEY,
  institution TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('sender', 'recipient'))
) STRICT;

CREATE TABLE IF NOT EXISTS credentials (
  fingerprint TEXT PRIMARY KEY,
  operator TEXT NOT NULL REFERENCES operators(id),
  enabled INTEGER NOT NULL CHECK (enabled IN (0,1))
) STRICT;

CREATE TABLE IF NOT EXISTS routes (
  id TEXT PRIMARY KEY,
  sender TEXT NOT NULL REFERENCES operators(id),
  recipient TEXT NOT NULL REFERENCES operators(id),
  current INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS revisions (
  route TEXT NOT NULL REFERENCES routes(id),
  revision INTEGER NOT NULL,
  purpose TEXT NOT NULL,
  sealing_key TEXT NOT NULL,
  sealing_fingerprint TEXT NOT NULL,
  lifetime INTEGER NOT NULL,
  enabled INTEGER NOT NULL CHECK (enabled IN (0,1)),
  collection_mode TEXT NOT NULL DEFAULT 'channel' CHECK (collection_mode IN ('channel', 'case')),
  recorded_at INTEGER NOT NULL,
  PRIMARY KEY (route, revision)
) STRICT;

CREATE TABLE IF NOT EXISTS deliveries (
  id INTEGER PRIMARY KEY,
  sender TEXT NOT NULL REFERENCES operators(id),
  recipient TEXT NOT NULL REFERENCES operators(id),
  request TEXT NOT NULL,
  route TEXT NOT NULL,
  revision INTEGER NOT NULL,
  envelope_digest TEXT NOT NULL,
  envelope_json TEXT NOT NULL,
  created INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('pending','acknowledged','withdrawn','rejected')),
  UNIQUE (sender, request),
  FOREIGN KEY (route, revision) REFERENCES revisions(route, revision)
) STRICT;
CREATE INDEX IF NOT EXISTS deliveries_by_recipient ON deliveries(recipient, id DESC);
CREATE INDEX IF NOT EXISTS deliveries_by_sender ON deliveries(sender, id DESC);
CREATE INDEX IF NOT EXISTS deliveries_by_revision ON deliveries(route, revision, state);

CREATE TABLE IF NOT EXISTS leases (
  id TEXT PRIMARY KEY,
  delivery INTEGER NOT NULL REFERENCES deliveries(id),
  operator TEXT NOT NULL REFERENCES operators(id),
  credential TEXT NOT NULL REFERENCES credentials(fingerprint),
  grant TEXT REFERENCES grants(token),
  offered INTEGER NOT NULL,
  deadline INTEGER NOT NULL,
  downloaded_at INTEGER,
  finished_at INTEGER,
  result TEXT CHECK (result IN ('accepted', 'unreadable')),
  UNIQUE(delivery, id)
) STRICT;
CREATE INDEX IF NOT EXISTS leases_by_delivery ON leases(delivery, deadline DESC);

-- Application-layer identity for the individual handler behind a shared workstation
-- certificate. A handler is a recipient-role operator without its own TLS credential.
CREATE TABLE IF NOT EXISTS handler_tokens (
  token TEXT PRIMARY KEY,
  handler TEXT NOT NULL UNIQUE REFERENCES operators(id),
  issued_at INTEGER NOT NULL,
  enabled INTEGER NOT NULL CHECK (enabled IN (0,1))
) STRICT;

-- Per-case receiving authorizations (派案). Each row binds one delivery (one case) to
-- one actual handler and to the registered workstation certificate that may present
-- it. The token is the independent basis for claim/content/receipt in case mode.
CREATE TABLE IF NOT EXISTS grants (
  token TEXT PRIMARY KEY,
  delivery INTEGER NOT NULL REFERENCES deliveries(id),
  handler TEXT NOT NULL REFERENCES operators(id),
  workstation TEXT NOT NULL REFERENCES credentials(fingerprint),
  status TEXT NOT NULL CHECK (status IN ('active', 'revoked', 'transferred')),
  issued_at INTEGER NOT NULL,
  issued_by TEXT NOT NULL,
  revoked_at INTEGER,
  revoke_reason TEXT,
  replacement TEXT REFERENCES grants(token)
) STRICT;
CREATE INDEX IF NOT EXISTS grants_by_delivery ON grants(delivery);
CREATE INDEX IF NOT EXISTS grants_by_handler ON grants(handler, status);
CREATE UNIQUE INDEX IF NOT EXISTS grants_active_handler
  ON grants(delivery, handler) WHERE status = 'active';

CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY,
  at INTEGER NOT NULL,
  kind TEXT NOT NULL,
  actor TEXT NOT NULL,
  route TEXT REFERENCES routes(id),
  delivery INTEGER REFERENCES deliveries(id),
  details TEXT NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS events_by_delivery ON events(delivery, id);
`;

// Incremental upgrade for databases frozen at user_version 1 (the initial release).
// New authorization tables are created before leases gains its grant foreign key.
const MIGRATION_V1 = `
CREATE TABLE IF NOT EXISTS handler_tokens (
  token TEXT PRIMARY KEY,
  handler TEXT NOT NULL UNIQUE REFERENCES operators(id),
  issued_at INTEGER NOT NULL,
  enabled INTEGER NOT NULL CHECK (enabled IN (0,1))
) STRICT;
CREATE TABLE IF NOT EXISTS grants (
  token TEXT PRIMARY KEY,
  delivery INTEGER NOT NULL REFERENCES deliveries(id),
  handler TEXT NOT NULL REFERENCES operators(id),
  workstation TEXT NOT NULL REFERENCES credentials(fingerprint),
  status TEXT NOT NULL CHECK (status IN ('active', 'revoked', 'transferred')),
  issued_at INTEGER NOT NULL,
  issued_by TEXT NOT NULL,
  revoked_at INTEGER,
  revoke_reason TEXT,
  replacement TEXT REFERENCES grants(token)
) STRICT;
CREATE INDEX IF NOT EXISTS grants_by_delivery ON grants(delivery);
CREATE INDEX IF NOT EXISTS grants_by_handler ON grants(handler, status);
CREATE UNIQUE INDEX IF NOT EXISTS grants_active_handler
  ON grants(delivery, handler) WHERE status = 'active';
ALTER TABLE revisions ADD COLUMN collection_mode TEXT NOT NULL DEFAULT 'channel' CHECK (collection_mode IN ('channel', 'case'));
ALTER TABLE leases ADD COLUMN grant TEXT REFERENCES grants(token);
`;

function transaction(db, kind, work) {
  db.exec(kind);
  try {
    const result = work();
    if (typeof result?.then === 'function') {
      throw new TypeError('Transaction callback must be synchronous');
    }
    db.exec('COMMIT');
    return result;
  } catch (error) {
    try {
      db.exec('ROLLBACK');
    } catch (rollbackError) {
      throw new AggregateError([error, rollbackError], 'Unable to roll back relay state');
    }
    throw error;
  }
}

export function openRepository(filename) {
  const db = new DatabaseSync(filename);
  try {
    db.exec('PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 3500;');
    const version = db.prepare('PRAGMA user_version').get().user_version;
    if (version !== 0 && version !== 1 && version !== 2) {
      throw new Error(`Unsupported relay database version ${version}`);
    }
    db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;');
    if (version === 0) {
      transaction(db, 'BEGIN IMMEDIATE', () => db.exec(SCHEMA + ' PRAGMA user_version = 2;'));
    } else if (version === 1) {
      transaction(db, 'BEGIN IMMEDIATE', () => db.exec(MIGRATION_V1 + ' PRAGMA user_version = 2;'));
    }
  } catch (error) {
    db.close();
    throw error;
  }
  const statements = new Map();
  const statement = (sql) => {
    if (!statements.has(sql)) {
      statements.set(sql, db.prepare(sql));
    }
    return statements.get(sql);
  };
  return {
    close: () => db.close(),
    write: (work) => transaction(db, 'BEGIN IMMEDIATE', work),
    read: (work) => transaction(db, 'BEGIN', work),
    get: (sql, ...args) => statement(sql).get(...args),
    all: (sql, ...args) => statement(sql).all(...args),
    run: (sql, ...args) => statement(sql).run(...args),
  };
}

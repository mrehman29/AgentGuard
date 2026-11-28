BEGIN TRANSACTION;
CREATE TABLE entries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        entry TEXT NOT NULL
    , created_at REAL NOT NULL DEFAULT 0.0, client_id TEXT DEFAULT NULL);
INSERT INTO "entries" VALUES(1,'{"time":"2025-12-29T12:00:00Z","source":"web","session_id":"k:a","label":"screen","outcome":"OK","cost_gbp":0.000256}',1767100000.0,'k');
CREATE TABLE reservations (
        id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL,
        amount_gbp REAL NOT NULL,
        expires_at REAL NOT NULL
    , client_id TEXT DEFAULT NULL, input_cost_per_1m_usd REAL, output_cost_per_1m_usd REAL, usd_to_gbp REAL);
INSERT INTO "reservations" VALUES('res-live','v2-sess',0.0012,4102444800.0,NULL,0.3,2.5,0.8);
INSERT INTO "reservations" VALUES('res-expired','v2-sess',0.0015000000000000002,1767100000.0,NULL,0.3,2.5,0.8);
INSERT INTO "reservations" VALUES('res-null-rates','k:a',0.002,4102444800.0,'k',NULL,NULL,NULL);
CREATE TABLE schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at REAL NOT NULL,
                description TEXT NOT NULL
            );
INSERT INTO "schema_migrations" VALUES(1,1767000000.0,'Baseline v1.0 schema');
INSERT INTO "schema_migrations" VALUES(2,1767000000.0,'Schema v2: client accounting, timestamps, rate storage');
CREATE TABLE session_caps (
        session_id TEXT PRIMARY KEY,
        cap_gbp REAL NOT NULL
    );
INSERT INTO "session_caps" VALUES('v2-sess',0.030000000000000002);
INSERT INTO "session_caps" VALUES('k:a',1.49e-09);
CREATE TABLE usage (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT NOT NULL,
        prompt_tokens INTEGER NOT NULL,
        candidates_tokens INTEGER NOT NULL,
        thoughts_tokens INTEGER NOT NULL,
        cost_gbp REAL NOT NULL,
        cleared INTEGER NOT NULL DEFAULT 0
    , created_at REAL NOT NULL DEFAULT 0.0, client_id TEXT DEFAULT NULL, summary INTEGER NOT NULL DEFAULT 0);
INSERT INTO "usage" VALUES(1,'v2-sess',400,60,20,0.000256,0,1767100000.0,NULL,0);
INSERT INTO "usage" VALUES(2,'v2-sess',100,10,0,0.1,0,1767100001.0,NULL,0);
INSERT INTO "usage" VALUES(3,'v2-sess',100,10,0,0.2,1,1767100002.0,NULL,0);
INSERT INTO "usage" VALUES(4,'k:a',900,90,9,1.1e-09,0,0.0,'k',1);
INSERT INTO "usage" VALUES(5,'k:a',10,1,0,0.30000000000000004,0,0.0,'k',1);
CREATE INDEX usage_session ON usage (session_id, cleared);
CREATE INDEX usage_client ON usage (client_id, cleared);
CREATE INDEX usage_created_at ON usage (created_at);
CREATE INDEX entries_client_id ON entries (client_id, id DESC);
CREATE INDEX entries_created_at ON entries (created_at);
CREATE INDEX reservations_client_id ON reservations (client_id);
CREATE INDEX reservations_expires_at ON reservations (expires_at);
CREATE INDEX usage_summary ON usage (session_id, cleared, client_id) WHERE summary = 1;
DELETE FROM "sqlite_sequence";
INSERT INTO "sqlite_sequence" VALUES('usage',6);
INSERT INTO "sqlite_sequence" VALUES('entries',1);
PRAGMA user_version = 2;
COMMIT;

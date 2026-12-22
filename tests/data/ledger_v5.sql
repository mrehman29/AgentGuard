BEGIN TRANSACTION;
CREATE TABLE budget_alerts (
    scope TEXT NOT NULL,
    target TEXT NOT NULL,
    window TEXT NOT NULL,
    period_key TEXT NOT NULL,
    threshold_pct INTEGER NOT NULL,
    triggered_at REAL NOT NULL,
    PRIMARY KEY (scope, target, window, period_key, threshold_pct)
);
INSERT INTO "budget_alerts" VALUES('client','k','daily','2025-12-30',80,1767052805.0);
CREATE TABLE budget_limits (
    scope TEXT NOT NULL,
    target TEXT NOT NULL,
    period TEXT NOT NULL,
    cap_nano INTEGER NOT NULL,
    updated_at REAL NOT NULL,
    updated_by TEXT,
    PRIMARY KEY (scope, target, period)
);
INSERT INTO "budget_limits" VALUES('client','k','daily',2000000000,1767052800.0,'admin');
CREATE TABLE entries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        entry TEXT NOT NULL
    , created_at REAL NOT NULL DEFAULT 0.0, client_id TEXT DEFAULT NULL, request_id TEXT, stage TEXT, risk_score INTEGER, owasp_tag TEXT, reason TEXT, model TEXT, input_sha256 TEXT, screened_input TEXT, input_truncated INTEGER NOT NULL DEFAULT 0);
CREATE TABLE model_blocks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    reservation_id TEXT NOT NULL,
    reserved_nano INTEGER NOT NULL,
    charged_nano INTEGER NOT NULL,
    input_bound_tokens INTEGER,
    input_tokens INTEGER NOT NULL,
    output_bound_tokens INTEGER,
    output_tokens INTEGER NOT NULL,
    created_at REAL NOT NULL,
    cleared_at REAL
);
CREATE TABLE "reservations" (
        id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL,
        amount_nano INTEGER NOT NULL,
        expires_at REAL NOT NULL,
        client_id TEXT DEFAULT NULL,
        input_cost_per_1m_usd REAL,
        output_cost_per_1m_usd REAL,
        usd_to_gbp REAL,
        cleared INTEGER NOT NULL DEFAULT 0,
        provider TEXT,
        model TEXT,
        input_bound_tokens INTEGER,
        output_bound_tokens INTEGER,
        measured_nano INTEGER,
        written_off_at REAL
    , created_at REAL NOT NULL DEFAULT 0.0);
INSERT INTO "reservations" VALUES('live-k','k:a',40000,4102444800.0,'k',0.3,2.5,0.8,0,'gemini','m',NULL,NULL,NULL,NULL,1767052830.0);
INSERT INTO "reservations" VALUES('live-bare','bare',15000,4102444800.0,NULL,0.3,2.5,0.8,0,'gemini','m',NULL,NULL,NULL,NULL,1767052840.0);
INSERT INTO "reservations" VALUES('expired-k','k:b',60000,1767053400.0,'k',0.3,2.5,0.8,0,'gemini','m',NULL,NULL,NULL,NULL,1767053300.0);
INSERT INTO "reservations" VALUES('expired-measured','k:a',80000,1767053700.0,'k',0.3,2.5,0.8,0,'gemini','m',NULL,NULL,30000,NULL,1767053600.0);
INSERT INTO "reservations" VALUES('expired-written-off','j:x',25000,1767053800.0,'j',0.3,2.5,0.8,0,'gemini','m',NULL,NULL,NULL,1767054800.0,1767053750.0);
INSERT INTO "reservations" VALUES('expired-legacy','legacy',7000,1000.0,NULL,0.3,2.5,0.8,0,'gemini','m',NULL,NULL,NULL,NULL,0.0);
CREATE TABLE retention_window (id INTEGER PRIMARY KEY CHECK (id = 1), cutoff REAL NOT NULL);
CREATE TABLE schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at REAL NOT NULL,
                description TEXT NOT NULL
            );
INSERT INTO "schema_migrations" VALUES(1,1797881367.7230043,'Baseline v1.0 schema');
INSERT INTO "schema_migrations" VALUES(2,1797881367.7230043,'Schema v2: client accounting, timestamps, rate storage');
INSERT INTO "schema_migrations" VALUES(3,1797881367.7230043,'Schema v3: integer money, estimated spend, model blocks');
INSERT INTO "schema_migrations" VALUES(4,1797881367.7230043,'Schema v4: audit trail columns, append-only entries');
INSERT INTO "schema_migrations" VALUES(5,1797881367.7230043,'Schema v5: budget periods, limits and alerts');
CREATE TABLE "session_caps" (
        session_id TEXT PRIMARY KEY,
        cap_nano INTEGER NOT NULL
    );
INSERT INTO "session_caps" VALUES('k:a',30000000);
CREATE TABLE "usage" (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT NOT NULL,
        prompt_tokens INTEGER NOT NULL,
        candidates_tokens INTEGER NOT NULL,
        thoughts_tokens INTEGER NOT NULL,
        cost_nano INTEGER NOT NULL,
        cleared INTEGER NOT NULL DEFAULT 0,
        created_at REAL NOT NULL DEFAULT 0.0,
        client_id TEXT DEFAULT NULL,
        summary INTEGER NOT NULL DEFAULT 0,
        estimated INTEGER NOT NULL DEFAULT 0,
        written_off_at REAL
    );
INSERT INTO "usage" VALUES(1,'k:a',400,60,20,256000,0,1767052799.5,'k',0,0,NULL);
INSERT INTO "usage" VALUES(2,'k:a',0,0,0,90000,0,1767052799.9999991,'k',0,1,NULL);
INSERT INTO "usage" VALUES(3,'k:a',0,0,0,70000,0,1767052800.0,'k',0,1,1767052860.0);
INSERT INTO "usage" VALUES(4,'k:a',10,1,0,5000,1,1767056400.0,'k',0,0,NULL);
INSERT INTO "usage" VALUES(5,'k:b',7,7,7,12345,0,1767225599.9999991,'k',0,0,NULL);
INSERT INTO "usage" VALUES(6,'k:b',9,9,0,54321,0,1767225600.0,'k',0,0,NULL);
INSERT INTO "usage" VALUES(7,'j:x',1,2,3,999,0,1767060000.0,'j',0,0,NULL);
INSERT INTO "usage" VALUES(8,'bare',100,10,1,31415,0,1767052810.0,NULL,0,0,NULL);
INSERT INTO "usage" VALUES(9,'bare',0,0,0,2718,0,1767052820.0,NULL,0,1,NULL);
INSERT INTO "usage" VALUES(10,'legacy',5,5,5,1000,0,0.0,NULL,0,0,NULL);
INSERT INTO "usage" VALUES(11,'legacy',0,0,0,3000,1,0.0,NULL,0,1,NULL);
INSERT INTO "usage" VALUES(12,'old-sum',4000,600,200,9100000,0,0.0,NULL,1,0,NULL);
INSERT INTO "usage" VALUES(13,'k:a',800,120,40,512000,0,1764547200.0,'k',1,0,NULL);
INSERT INTO "usage" VALUES(14,'k:a',0,0,0,180000,1,1764547200.0,'k',1,1,NULL);
INSERT INTO "usage" VALUES(15,'k:c',0,0,0,44000,0,1764547200.0,'k',1,1,1767052920.0);
CREATE INDEX usage_session ON usage (session_id, cleared, estimated);
CREATE INDEX usage_client ON usage (client_id, cleared);
CREATE INDEX usage_created_at ON usage (created_at) WHERE written_off_at IS NULL;
CREATE INDEX entries_client_id ON entries (client_id, id DESC);
CREATE INDEX entries_created_at ON entries (created_at);
CREATE INDEX reservations_session ON reservations (session_id);
CREATE INDEX reservations_client_id ON reservations (client_id);
CREATE INDEX reservations_expires_at ON reservations (expires_at);
CREATE INDEX usage_summary ON usage (session_id, cleared, client_id, estimated, created_at, written_off_at) WHERE summary = 1 AND written_off_at IS NULL;
CREATE INDEX usage_counted ON usage (cost_nano) WHERE written_off_at IS NULL;
CREATE INDEX usage_estimated ON usage (created_at, cost_nano) WHERE estimated = 1 AND written_off_at IS NULL;
CREATE INDEX model_blocks_open ON model_blocks (provider, model) WHERE cleared_at IS NULL;
CREATE INDEX entries_request_id ON entries (request_id) WHERE request_id IS NOT NULL;
CREATE TRIGGER entries_no_update BEFORE UPDATE ON entries BEGIN SELECT RAISE(ABORT, 'audit entries cannot be changed'); END;
CREATE TRIGGER entries_no_replace BEFORE INSERT ON entries WHEN EXISTS (SELECT 1 FROM entries WHERE id = NEW.id) BEGIN SELECT RAISE(ABORT, 'audit entries cannot be replaced'); END;
CREATE TRIGGER entries_no_delete BEFORE DELETE ON entries WHEN NOT EXISTS (SELECT 1 FROM retention_window WHERE OLD.created_at > 0 AND OLD.created_at < cutoff) BEGIN SELECT RAISE(ABORT, 'audit entries are removed only by retention'); END;
CREATE INDEX usage_counted_created ON usage (created_at, cost_nano) WHERE written_off_at IS NULL;
CREATE INDEX usage_client_created ON usage (client_id, cleared, created_at);
CREATE INDEX reservations_created_at ON reservations (created_at);
CREATE INDEX usage_prunable ON usage (created_at) WHERE written_off_at IS NULL AND summary = 0;
DELETE FROM "sqlite_sequence";
INSERT INTO "sqlite_sequence" VALUES('usage',15);
COMMIT;
PRAGMA user_version = 5;

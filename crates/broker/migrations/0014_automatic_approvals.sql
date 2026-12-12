-- Rules and immutable, passkey-approved versions. Pausing or deleting a rule
-- never removes the version referenced by request history.
CREATE TABLE automatic_rules (
    id              TEXT PRIMARY KEY,
    agent           TEXT NOT NULL REFERENCES agents(name),
    repository      TEXT NOT NULL COLLATE NOCASE,
    extras          TEXT NOT NULL,
    revision        INTEGER NOT NULL CHECK (revision > 0),
    state           TEXT NOT NULL CHECK (state IN ('enabled', 'paused', 'needs_review', 'deleted')),
    generation      INTEGER NOT NULL CHECK (generation > 0)
);
CREATE UNIQUE INDEX automatic_rule_slot ON automatic_rules(agent, repository, extras)
    WHERE state != 'deleted';

CREATE TABLE automatic_rule_versions (
    rule_id         TEXT NOT NULL REFERENCES automatic_rules(id),
    revision        INTEGER NOT NULL,
    scope           TEXT NOT NULL,
    passkey_id      TEXT NOT NULL,
    created_at      INTEGER NOT NULL,
    PRIMARY KEY (rule_id, revision)
);
CREATE VIEW current_automatic_rules AS
    SELECT r.*, v.scope FROM automatic_rules r
    LEFT JOIN automatic_rule_versions v ON v.rule_id = r.id AND v.revision = r.revision;

-- The grant can also be an earlier, still-live grant reused by this request.
CREATE TABLE automatic_decisions (
    request_id      TEXT PRIMARY KEY REFERENCES requests(id),
    rule_id         TEXT NOT NULL,
    revision        INTEGER NOT NULL,
    grant_id        TEXT NOT NULL REFERENCES grants(id),
    reused          INTEGER NOT NULL CHECK (reused IN (0, 1)),
    FOREIGN KEY (rule_id, revision) REFERENCES automatic_rule_versions(rule_id, revision)
);
CREATE INDEX automatic_decisions_rule ON automatic_decisions(rule_id, request_id);
CREATE UNIQUE INDEX automatic_grant_rule ON automatic_decisions(grant_id) WHERE reused = 0;

CREATE TABLE automatic_checks (
    agent           TEXT NOT NULL REFERENCES agents(name),
    started_at      INTEGER NOT NULL
);
CREATE INDEX automatic_checks_recent ON automatic_checks(agent, started_at DESC);

-- Unlike an owner denial, a policy refusal has never entered the pending queue.
CREATE TABLE github_request_refusals (
    request_id      TEXT PRIMARY KEY REFERENCES requests(id),
    reason          TEXT NOT NULL
);
CREATE TABLE request_limit_history (
    id              INTEGER PRIMARY KEY,
    agent           TEXT NOT NULL REFERENCES agents(name),
    created_at      INTEGER NOT NULL,
    pending         INTEGER NOT NULL,
    rate            INTEGER NOT NULL
);
CREATE INDEX request_limit_history_recent ON request_limit_history(created_at DESC, id DESC);
CREATE INDEX requests_history_recent ON requests(created_at DESC, id DESC);

CREATE TABLE history_repositories (
    repository TEXT COLLATE NOCASE NOT NULL,
    request_id TEXT NOT NULL REFERENCES requests(id),
    PRIMARY KEY (repository, request_id)
) WITHOUT ROWID;
CREATE VIEW request_repository_names AS
    SELECT r.id AS request_id, names.value AS repository
    FROM requests r JOIN json_each(r.body, '$.access.repositories') names
    WHERE json_extract(r.body, '$.access.kind') = 'github_token'
    UNION ALL
    SELECT id, json_extract(body, '$.access.repository') FROM requests
    WHERE json_extract(body, '$.access.kind') = 'release';
INSERT OR IGNORE INTO history_repositories
    SELECT repository, request_id FROM request_repository_names;
CREATE TRIGGER history_repository_on_request AFTER INSERT ON requests BEGIN
    INSERT OR IGNORE INTO history_repositories
        SELECT repository, request_id FROM request_repository_names WHERE request_id = NEW.id;
END;

ALTER TABLE grants ADD COLUMN revoked_by TEXT;

-- Key rotation and invalidation share the operator command's transaction.
-- Retain the approved versions for History. The running broker delivers
-- these outbox entries even if the rotation used its separate server CLI.
CREATE TRIGGER automatic_agent_key_changed AFTER UPDATE OF key_fingerprint ON agents
WHEN OLD.key_fingerprint IS NOT NEW.key_fingerprint BEGIN
    INSERT INTO unwritten_audit (event, took_effect_at)
        SELECT json_object('type', 'automatic_rule_stopped', 'rule_id', id,
                           'revision', revision, 'deleted', json('false'), 'needs_review', json('true')),
               unixepoch()
        FROM automatic_rules WHERE agent = NEW.name AND state = 'enabled';

    INSERT INTO unwritten_audit (event, took_effect_at)
        SELECT json_object('type', 'grant_revoked', 'grant_id', g.id, 'by', 'agent key changed'),
               unixepoch()
        FROM grants g JOIN automatic_decisions d ON d.grant_id = g.id AND d.reused = 0
        WHERE g.agent = NEW.name AND g.revoked_at IS NULL AND g.not_after > unixepoch();

    UPDATE grants SET revoked_at = unixepoch(), revoked_by = 'agent key changed'
        WHERE agent = NEW.name AND revoked_at IS NULL AND not_after > unixepoch()
        AND id IN (SELECT grant_id FROM automatic_decisions WHERE reused = 0);

    UPDATE requests SET status = 'revoked'
        WHERE agent = NEW.name AND status = 'approved' AND id IN (
            SELECT request_id FROM grants WHERE agent = NEW.name AND revoked_by = 'agent key changed'
        );

    UPDATE automatic_rules SET state = 'needs_review', generation = generation + 1
        WHERE agent = NEW.name AND state = 'enabled';
END;

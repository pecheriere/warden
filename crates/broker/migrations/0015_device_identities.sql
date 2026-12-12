-- The original credential slot holds either a lowercase hexadecimal SHA256
-- or a disjoint, non-secret device marker. No bearer can hash to a marker.
-- Keep the physical layout and all foreign keys, expose logical identities
-- to enrolment, authentication and automatic rules through one view.
CREATE VIEW agent_identities AS
SELECT name, created_at, revoked_at,
       CASE WHEN key_hash = 'device:' || name THEN 'device' ELSE auth_kind END AS auth_kind,
       CASE WHEN key_hash = 'device:' || name THEN key_hash ELSE key_fingerprint END AS key_fingerprint
FROM agents;

-- Never transfer a device's grants or rules to another credential.
CREATE TRIGGER immutable_device BEFORE UPDATE OF name, key_hash, auth_kind ON agents
WHEN OLD.key_hash = 'device:' || OLD.name OR NEW.key_hash = 'device:' || NEW.name
BEGIN
    SELECT RAISE(ABORT, 'device identity cannot be changed');
END;

-- Operator-approved exact, parameterless GETs. No access by default.
CREATE TABLE device_reads (
    agent TEXT NOT NULL REFERENCES agents(name),
    secret TEXT NOT NULL,
    url TEXT NOT NULL,
    PRIMARY KEY (agent, secret, url)
);
ALTER TABLE requests ADD COLUMN device_read INTEGER NOT NULL DEFAULT 0 CHECK (device_read IN (0,1));

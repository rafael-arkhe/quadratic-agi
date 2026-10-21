-- Role segregation and initialization
CREATE ROLE arkhe_append NOSUPERUSER NOBYPASSRLS NOLOGIN;
CREATE ROLE arkhe_read NOSUPERUSER NOBYPASSRLS NOLOGIN;
CREATE ROLE arkhe_admin NOSUPERUSER NOBYPASSRLS NOLOGIN;

CREATE TABLE IF NOT EXISTS verification_records (
    record_hash UUID PRIMARY KEY,
    prev_hash UUID,
    tenant_id UUID NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS mmr_checkpoints (
    checkpoint_hash UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS stamp_evidence (
    evidence_hash UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS usage_events (
    event_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Basic permissions
GRANT INSERT, SELECT ON verification_records TO arkhe_append;
GRANT SELECT ON verification_records TO arkhe_read;

GRANT INSERT, SELECT ON mmr_checkpoints TO arkhe_append;
GRANT SELECT ON mmr_checkpoints TO arkhe_read;

GRANT INSERT, SELECT ON stamp_evidence TO arkhe_append;
GRANT SELECT ON stamp_evidence TO arkhe_read;

GRANT INSERT, SELECT ON usage_events TO arkhe_append;
GRANT SELECT ON usage_events TO arkhe_read;

-- Enforcement on other evidence tables
ALTER TABLE mmr_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE mmr_checkpoints FORCE ROW LEVEL SECURITY;

ALTER TABLE stamp_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE stamp_evidence FORCE ROW LEVEL SECURITY;

ALTER TABLE usage_events ENABLE ROW LEVEL SECURITY;

export const SCHEMA_VERSION = 2;

export const SCHEMA = `
CREATE TABLE gateway_registry (
  slot INTEGER PRIMARY KEY CHECK (slot = 1),
  fingerprint TEXT NOT NULL
) STRICT;

-- Every ledger row is keyed by the unique transport identity
-- (registry shipment.transportId), never by the reused external waybill id.
CREATE TABLE evidence (
  transport TEXT NOT NULL,
  leg TEXT NOT NULL,
  digest TEXT NOT NULL,
  slot INTEGER NOT NULL CHECK (slot >= -1),
  category TEXT NOT NULL CHECK (category IN ('canonical', 'contradiction')),
  received_at INTEGER NOT NULL,
  wire TEXT NOT NULL CHECK (json_valid(wire)),
  PRIMARY KEY (transport, leg, digest)
) STRICT, WITHOUT ROWID;

CREATE UNIQUE INDEX evidence_canonical_slot ON evidence (transport, leg, slot)
WHERE category = 'canonical';

CREATE TABLE quarantine (
  transport TEXT NOT NULL,
  leg TEXT NOT NULL,
  triggering_digest TEXT NOT NULL,
  code TEXT NOT NULL,
  recorded_at INTEGER NOT NULL,
  PRIMARY KEY (transport, leg),
  FOREIGN KEY (transport, leg, triggering_digest) REFERENCES evidence (transport, leg, digest)
) STRICT, WITHOUT ROWID;

CREATE TABLE reviews (
  transport TEXT NOT NULL,
  leg TEXT NOT NULL,
  request_id TEXT NOT NULL,
  operator TEXT NOT NULL,
  site TEXT NOT NULL,
  seal_digest TEXT NOT NULL,
  decision TEXT NOT NULL CHECK (decision IN ('approve', 'hold')),
  note TEXT NOT NULL,
  recorded_at INTEGER NOT NULL,
  PRIMARY KEY (transport, leg),
  FOREIGN KEY (transport, leg, seal_digest) REFERENCES evidence (transport, leg, digest)
) STRICT, WITHOUT ROWID;

CREATE TABLE permits (
  id TEXT PRIMARY KEY,
  transport TEXT NOT NULL,
  waybill TEXT NOT NULL,
  issue_request TEXT NOT NULL,
  issued_by TEXT NOT NULL,
  destination TEXT NOT NULL,
  ttl_ms INTEGER NOT NULL CHECK (ttl_ms > 0),
  issued_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL CHECK (expires_at > issued_at),
  proof TEXT NOT NULL CHECK (json_valid(proof)),
  status TEXT NOT NULL CHECK (status IN ('active', 'redeemed', 'expired', 'revoked')),
  finalized_at INTEGER,
  CONSTRAINT complete_state CHECK ((status = 'active') = (finalized_at IS NULL)),
  UNIQUE (transport, issue_request)
) STRICT;

CREATE UNIQUE INDEX shipment_single_active_permit ON permits (transport) WHERE status = 'active';
CREATE UNIQUE INDEX shipment_single_redemption ON permits (transport) WHERE status = 'redeemed';
CREATE INDEX shipment_permit_history ON permits (transport, issued_at, id);

CREATE TABLE redemptions (
  permit TEXT PRIMARY KEY REFERENCES permits(id),
  request_id TEXT NOT NULL,
  operator TEXT NOT NULL,
  site TEXT NOT NULL,
  redeemed_at INTEGER NOT NULL
) STRICT;

-- Authenticated legacy envelopes whose external waybill number matches several
-- registered transports and whose signed capture time fits more than one route.
-- The original signed wire is preserved verbatim; nothing here is re-signed.
CREATE TABLE attribution_pending (
  digest TEXT PRIMARY KEY,
  waybill TEXT NOT NULL,
  leg TEXT NOT NULL,
  device TEXT NOT NULL,
  wire TEXT NOT NULL CHECK (json_valid(wire)),
  candidates TEXT NOT NULL CHECK (json_valid(candidates)),
  received_at INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending', 'resolved')),
  resolved_transport TEXT,
  resolved_at INTEGER,
  resolution_request TEXT,
  resolver TEXT,
  note TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE INDEX attribution_pending_status ON attribution_pending (status, received_at);

-- Immutable manual attribution decisions. The original envelope is never edited;
-- this record only names the transport the unchanged evidence is admitted to.
CREATE TABLE attribution_decisions (
  id INTEGER PRIMARY KEY,
  digest TEXT NOT NULL UNIQUE,
  waybill TEXT NOT NULL,
  transport TEXT NOT NULL,
  leg TEXT NOT NULL,
  request_id TEXT NOT NULL,
  operator TEXT NOT NULL,
  site TEXT NOT NULL,
  note TEXT NOT NULL,
  recorded_at INTEGER NOT NULL,
  outcome TEXT NOT NULL CHECK (json_valid(outcome)),
  UNIQUE (operator, request_id)
) STRICT;

CREATE TABLE audit (
  id INTEGER PRIMARY KEY,
  transport TEXT NOT NULL,
  event TEXT NOT NULL,
  actor TEXT NOT NULL,
  at INTEGER NOT NULL,
  facts TEXT NOT NULL CHECK (json_valid(facts))
) STRICT;

CREATE INDEX transport_audit_order ON audit (transport, id);
`;

import { createHash, verify } from 'node:crypto';
import {
  base64url, hexDigest, identifier, integer, malformed, Problem, record,
  selection, sha256, timestamp,
} from './fields.js';

export const PROTOCOL = 'coldchain.evidence.v1';
export const TRANSPORT_PROTOCOL = 'coldchain.evidence.v2';
export const MAX_SAMPLES = 4096;
const SIGNING_PREFIX_V1 = 'coldchain-gateway:signed-envelope:v1\n';
const SIGNING_PREFIX_V2 = 'coldchain-gateway:signed-envelope:v2\n';
const MANIFEST_PREFIX = 'coldchain-gateway:leg-manifest:v1\n';

const V1_STATEMENT_FIELDS = ['protocol', 'shipmentId', 'legId', 'deviceId', 'kind', 'capturedAt', 'payload'];
const V2_STATEMENT_FIELDS = ['protocol', 'shipmentId', 'transportId', 'legId', 'deviceId', 'kind', 'capturedAt', 'payload'];

function sampleFields(value) {
  record(value, ['seq', 'temperatureMilliC', 'humidityMilliPct'], 'sample payload');
  return {
    seq: integer(value.seq, 0, MAX_SAMPLES - 1, 'seq'),
    temperatureMilliC: integer(value.temperatureMilliC, -100_000, 100_000, 'temperatureMilliC'),
    humidityMilliPct: integer(value.humidityMilliPct, 0, 100_000, 'humidityMilliPct'),
  };
}

function sealFields(value) {
  record(value, ['sampleCount', 'manifest'], 'seal payload');
  return {
    sampleCount: integer(value.sampleCount, 1, MAX_SAMPLES, 'sampleCount'),
    manifest: hexDigest(value.manifest, 'manifest'),
  };
}

export function normalizeStatement(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    malformed('statement must be an object');
  }
  const upgraded = value.protocol === TRANSPORT_PROTOCOL;
  record(value, upgraded ? V2_STATEMENT_FIELDS : V1_STATEMENT_FIELDS, 'statement');
  const protocol = selection(value.protocol, [PROTOCOL, TRANSPORT_PROTOCOL], 'protocol');
  const kind = selection(value.kind, ['sample', 'seal'], 'kind');
  // Insertion order is the canonical signed field order.
  const statement = {
    protocol,
    shipmentId: identifier(value.shipmentId, 'shipmentId'),
  };
  if (protocol === TRANSPORT_PROTOCOL) {
    statement.transportId = identifier(value.transportId, 'transportId');
  }
  statement.legId = identifier(value.legId, 'legId');
  statement.deviceId = identifier(value.deviceId, 'deviceId');
  statement.kind = kind;
  statement.capturedAt = timestamp(value.capturedAt, 'capturedAt');
  statement.payload = kind === 'sample' ? sampleFields(value.payload) : sealFields(value.payload);
  return statement;
}

function statementBytes(statement) {
  const prefix = statement.protocol === TRANSPORT_PROTOCOL ? SIGNING_PREFIX_V2 : SIGNING_PREFIX_V1;
  return Buffer.from(prefix + JSON.stringify(statement), 'utf8');
}

export function signingBytes(statement) {
  return statementBytes(normalizeStatement(statement));
}

export function statementDigest(statement) {
  return sha256(signingBytes(statement));
}

export function manifestDigest(sampleHashes) {
  const hash = createHash('sha256').update(MANIFEST_PREFIX);
  for (const sampleHash of sampleHashes) {
    hash.update(hexDigest(sampleHash, 'sample hash') + '\n');
  }
  return hash.digest('hex');
}

export function parseEnvelope(value) {
  record(value, ['statement', 'signature'], 'envelope');
  const statement = normalizeStatement(value.statement);
  const signatureBytes = base64url(value.signature, 64, 'signature');
  const bytes = statementBytes(statement);
  return {
    statement,
    signature: value.signature,
    signatureBytes,
    bytes,
    digest: sha256(bytes),
  };
}

export function verifyEnvelopeSignature(registry, envelope) {
  const { statement, bytes, signatureBytes } = envelope;
  const device = registry.devices.get(statement.deviceId);
  if (!device || !verify(null, bytes, device.key, signatureBytes)) {
    throw new Problem(401, 'unverified_device', 'the device signature could not be verified');
  }
  return device;
}

// All transports the signed statement can be structurally bound to: the
// external waybill must match and the (legId, deviceId) pair must be a
// configured leg of that transport. Sequence numbers and station history are
// deliberately NOT used for attribution.
export function scopeCandidates(registry, statement) {
  if (statement.protocol === TRANSPORT_PROTOCOL) {
    const shipment = registry.transports.get(statement.transportId);
    if (!shipment) return [];
    if (statement.shipmentId !== shipment.id) {
      throw new Problem(403, 'waybill_identity_mismatch',
        'the signed shipmentId does not match the external waybill of the named transport');
    }
    const leg = shipment.legsById.get(statement.legId);
    if (!leg || leg.deviceId !== statement.deviceId) return [];
    return [{ shipment, leg }];
  }
  const ways = registry.waybills.get(statement.shipmentId) ?? [];
  const candidates = [];
  for (const shipment of ways) {
    const leg = shipment.legsById.get(statement.legId);
    if (leg && leg.deviceId === statement.deviceId) {
      candidates.push({ shipment, leg });
    }
  }
  return candidates;
}

// Signed capture time plausibly sits inside the registered reporting window.
// Used only to narrow candidates; overlapping windows remain ambiguous.
export function statementFitsWindow(statement, leg) {
  if (statement.kind === 'sample') {
    return statement.capturedAt >= leg.startsAt && statement.capturedAt <= leg.endsAt;
  }
  return statement.capturedAt >= leg.endsAt;
}

export function checkStatementWindow(statement, leg, now, futureSkewMs) {
  if (statement.capturedAt > now + futureSkewMs) {
    throw new Problem(422, 'future_statement', 'capturedAt exceeds the allowed future clock skew');
  }
  if (statement.kind === 'sample') {
    if (statement.capturedAt < leg.startsAt || statement.capturedAt > leg.endsAt) {
      throw new Problem(422, 'outside_observation_window', 'the sample is outside the leg observation window');
    }
  } else if (statement.capturedAt < leg.endsAt) {
    throw new Problem(422, 'premature_seal', 'the seal was signed before the leg ended');
  }
}

// Verify an envelope against one known transport (offline bundle replay and
// admission to an attributed transport).
export function authorizeForRoute(registry, envelope, shipment, leg, now) {
  verifyEnvelopeSignature(registry, envelope);
  const { statement } = envelope;
  let boundToExpected = false;
  if (statement.protocol === TRANSPORT_PROTOCOL) {
    boundToExpected = statement.transportId === shipment.transportId && statement.shipmentId === shipment.id;
  } else {
    boundToExpected = statement.shipmentId === shipment.id;
  }
  const bound = shipment.legsById.get(statement.legId);
  if (!boundToExpected || bound !== leg || leg.deviceId !== statement.deviceId) {
    malformed('evidence belongs to another leg or shipment');
  }
  checkStatementWindow(statement, leg, now, registry.futureSkewMs);
  return { shipment, leg };
}

// Backwards-compatible single-route authorization used by tooling that already
// resolves the unique registry shipment from the statement's waybill id.
export function authorizeEnvelope(registry, envelope, now) {
  verifyEnvelopeSignature(registry, envelope);
  const candidates = scopeCandidates(registry, envelope.statement);
  if (candidates.length !== 1) {
    throw new Problem(409, 'waybill_ambiguous',
      'the statement does not name a unique transport; explicit transportId or attribution is required');
  }
  const route = candidates[0];
  checkStatementWindow(envelope.statement, route.leg, now, registry.futureSkewMs);
  return route;
}

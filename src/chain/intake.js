import {
  checkStatementWindow, parseEnvelope, scopeCandidates, statementFitsWindow,
  TRANSPORT_PROTOCOL, verifyEnvelopeSignature,
} from '../wire/envelope.js';
import { Problem } from '../wire/fields.js';

export const SEAL_SLOT = -1;

export function sealCount(row) {
  return row ? JSON.parse(row.wire).statement.payload.sampleCount : null;
}

function contradiction(ledger, envelope, shipment, leg, timing, code, other) {
  const { deviceId } = envelope.statement;
  ledger.saveEvidence(shipment.transportId, leg.id, envelope, slotFor(envelope), 'contradiction', timing.evidenceAt);
  ledger.holdLeg(shipment.transportId, leg.id, envelope.digest, code, timing.stateAt);
  ledger.appendAudit(shipment.transportId, 'leg_quarantined', deviceId, timing.stateAt, {
    waybillId: shipment.id,
    legId: leg.id,
    slot: slotFor(envelope),
    digest: envelope.digest,
    otherDigest: other.digest,
    code,
    routing: envelope.statement.protocol === TRANSPORT_PROTOCOL ? 'explicit_transport' : 'legacy_waybill',
  });
  return {
    disposition: 'quarantined',
    digest: envelope.digest,
    receivedAt: timing.evidenceAt,
    changed: true,
    code,
  };
}

function slotFor(envelope) {
  const { kind, payload } = envelope.statement;
  return kind === 'sample' ? payload.seq : SEAL_SLOT;
}

// Admit one already-authenticated envelope into a resolved transport/leg.
// `timing.evidenceAt` preserves the original first-receipt time (important for
// messages that waited in attribution pending); `timing.stateAt` stamps the
// state transition performed by this admission.
export function intake(ledger, envelope, shipment, leg, timing) {
  const { digest } = envelope;
  const transport = shipment.transportId;
  const { kind, payload } = envelope.statement;
  const slot = slotFor(envelope);
  const known = ledger.evidenceByDigest(transport, leg.id, digest);
  if (known) {
    return {
      digest,
      disposition: 'duplicate',
      originalDisposition: known.category === 'canonical' ? 'accepted' : 'quarantined',
      receivedAt: known.received_at,
    };
  }
  const quarantine = ledger.quarantine(transport, leg.id);
  if (quarantine) {
    return {
      digest,
      disposition: 'closed',
      code: quarantine.code,
    };
  }
  const existing = ledger.canonicalAt(transport, leg.id, slot);
  if (existing) {
    return contradiction(ledger, envelope, shipment, leg, timing, 'conflicting_slot', existing);
  }
  if (kind === 'seal') {
    const { largest_slot: largest } = ledger.canonicalSummary(transport, leg.id);
    if (largest !== null && largest >= payload.sampleCount) {
      const other = ledger.canonicalAt(transport, leg.id, largest);
      return contradiction(ledger, envelope, shipment, leg, timing, 'seal_excludes_sample', other);
    }
  } else {
    const seal = ledger.canonicalAt(transport, leg.id, SEAL_SLOT);
    if (seal && payload.seq >= sealCount(seal)) {
      return contradiction(ledger, envelope, shipment, leg, timing, 'sample_outside_seal', seal);
    }
  }
  ledger.saveEvidence(transport, leg.id, envelope, slot, 'canonical', timing.evidenceAt);
  ledger.appendAudit(transport, kind === 'seal' ? 'seal_received' : 'sample_received',
    envelope.statement.deviceId, timing.stateAt, {
      waybillId: shipment.id,
      legId: leg.id,
      slot,
      digest,
      routing: envelope.statement.protocol === TRANSPORT_PROTOCOL ? 'explicit_transport' : 'legacy_waybill',
    });
  return { disposition: 'accepted', digest, receivedAt: timing.evidenceAt, changed: false };
}

function pendingReceipt(row) {
  return {
    disposition: 'attribution_pending',
    code: 'attribution_required',
    digest: row.digest,
    receivedAt: row.received_at,
    waybillId: row.waybill,
    candidates: JSON.parse(row.candidates),
  };
}

// Entry point for POST /v1/messages. Signature verification happens before any
// durable state. Routing prefers an explicit transport identity (v2); legacy v1
// statements are narrowed by the signed capture window and, when more than one
// transport remains plausible, parked for attribution proof instead of being
// guessed into either shipment.
export function ingestEvidence(registry, ledger, wire, now, onQuarantine) {
  const envelope = parseEnvelope(wire);
  verifyEnvelopeSignature(registry, envelope);
  const statement = envelope.statement;
  const candidates = scopeCandidates(registry, statement);
  if (candidates.length === 0) {
    throw new Problem(403, 'outside_device_scope',
      'the device is not assigned to a registered leg carrying this waybill');
  }

  const admit = (route) => {
    checkStatementWindow(statement, route.leg, now, registry.futureSkewMs);
    return ledger.write(() => {
      const receipt = intake(ledger, envelope, route.shipment, route.leg, { evidenceAt: now, stateAt: now });
      if (receipt.changed) {
        onQuarantine(route.shipment.transportId, route.leg.id, receipt.code, now);
      }
      return receipt;
    });
  };

  if (statement.protocol === TRANSPORT_PROTOCOL) {
    // The upgraded probe signed the exact transport identity into the envelope.
    return admit(candidates[0]);
  }

  if (candidates.length === 1) {
    return admit(candidates[0]);
  }

  const fitting = candidates.filter(({ leg }) => statementFitsWindow(statement, leg));
  if (fitting.length === 1) {
    return admit(fitting[0]);
  }
  if (fitting.length === 0) {
    // The signed capture is outside every candidate window: preserve the same
    // strict validation failure as the single-route path instead of parking.
    checkStatementWindow(statement, candidates[0].leg, now, registry.futureSkewMs);
    throw new Problem(422, 'outside_observation_window', 'the message fits no registered transport window');
  }

  // Two or more transports remain plausible. Never choose by slot presence or
  // by the device's last seen station; keep the original bytes as pending proof.
  return ledger.write(() => {
    const existing = ledger.pendingByDigest(envelope.digest);
    if (existing) {
      // Already attributed and admitted: a later re-transmission is the same
      // signed message and must read back the original evidence receipt.
      if (existing.status === 'resolved' && existing.resolved_transport) {
        const target = registry.transports.get(existing.resolved_transport);
        const leg = target?.legsById.get(existing.leg);
        if (target && leg) {
          checkStatementWindow(envelope.statement, leg, now, registry.futureSkewMs);
          const receipt = intake(ledger, envelope, target, leg, {
            evidenceAt: existing.received_at,
            stateAt: now,
          });
          if (receipt.changed) {
            onQuarantine(target.transportId, leg.id, receipt.code, now);
          }
          return receipt;
        }
      }
      return pendingReceipt(existing);
    }
    const candidateIds = fitting.map(({ shipment }) => shipment.transportId);
    ledger.savePending({
      digest: envelope.digest,
      waybill: statement.shipmentId,
      leg: statement.legId,
      device: statement.deviceId,
      wire: JSON.stringify({ statement, signature: envelope.signature }),
      candidates: candidateIds,
      receivedAt: now,
    });
    for (const { shipment } of fitting) {
      ledger.appendAudit(shipment.transportId, 'attribution_pending', statement.deviceId, now, {
        waybillId: statement.shipmentId,
        legId: statement.legId,
        slot: slotFor(envelope),
        digest: envelope.digest,
        candidates: candidateIds,
      });
    }
    return {
      disposition: 'attribution_pending',
      code: 'attribution_required',
      digest: envelope.digest,
      receivedAt: now,
      waybillId: statement.shipmentId,
      candidates: candidateIds,
    };
  });
}

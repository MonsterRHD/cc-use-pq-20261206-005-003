import { conflict, hexDigest, identifier, malformed, Problem, record } from '../wire/fields.js';
import { checkStatementWindow, parseEnvelope } from '../wire/envelope.js';
import { requireCapability, transportSummary } from '../wire/registry.js';
import { intake } from './intake.js';

function attributionFields(value, withTransport = false) {
  const fields = withTransport
    ? ['requestId', 'digest', 'transportId', 'note']
    : ['requestId', 'digest', 'note'];
  record(value, fields, 'attribution request');
  const note = value.note;
  if (typeof note !== 'string' || note.length > 240 || /[\p{Cc}\p{Cs}]/u.test(note)) {
    malformed('attribution note must be at most 240 characters without control characters');
  }
  return {
    requestId: identifier(value.requestId, 'attribution.requestId'),
    digest: hexDigest(value.digest, 'attribution.digest'),
    transportId: withTransport ? identifier(value.transportId, 'attribution.transportId') : null,
    note,
  };
}

export function attributionView(decision) {
  return {
    requestId: decision.request_id,
    digest: decision.digest,
    waybillId: decision.waybill,
    transportId: decision.transport,
    legId: decision.leg,
    operator: decision.operator,
    site: decision.site,
    note: decision.note,
    recordedAt: decision.recorded_at,
    intake: JSON.parse(decision.outcome),
  };
}

function pendingSummary(row, registry) {
  const candidates = JSON.parse(row.candidates).map((transportId) => {
    const shipment = registry.transports.get(transportId);
    return shipment ? transportSummary(shipment) : { transportId };
  });
  return {
    digest: row.digest,
    waybillId: row.waybill,
    legId: row.leg,
    deviceId: row.device,
    receivedAt: row.received_at,
    status: row.status,
    resolvedTransportId: row.resolved_transport ?? null,
    candidates,
  };
}

export function pendingQueue(ledger, registry, limit) {
  return ledger.read(() => ledger.pendingList('pending', limit).map((row) => pendingSummary(row, registry)));
}

export function attributionDetail(ledger, registry, digest) {
  return ledger.read(() => {
    const row = ledger.pendingByDigest(digest);
    const decision = ledger.attributionByDigest(digest);
    if (!row && !decision) {
      throw new Problem(404, 'attribution_not_found', 'no attribution record matches this message digest');
    }
    const summary = row
      ? pendingSummary(row, registry)
      : {
        digest,
        waybillId: decision.waybill,
        legId: decision.leg,
        deviceId: null,
        receivedAt: decision.recorded_at,
        status: 'resolved',
        resolvedTransportId: decision.transport,
        candidates: [{ transportId: decision.transport }],
      };
    return {
      ...summary,
      // The verbatim signed envelope is the reviewable original evidence.
      envelope: row ? JSON.parse(row.wire) : null,
      decision: decision ? attributionView(decision) : null,
    };
  });
}

// Authorize an operator's manual attribution and admit the unchanged original
// envelope into the chosen transport inside one ledger transaction. The pending
// record and the immutable decision are the only things written around the
// evidence intake; the original wire is never modified or re-signed.
export function resolveAttribution(registry, ledger, operator, shipment, payload, now, onQuarantine) {
  const proposed = attributionFields(payload);
  requireCapability(operator, 'attribute', shipment.sites);
  return ledger.write(() => {
    const priorRequest = ledger.attributionByRequest(operator.id, proposed.requestId);
    if (priorRequest) {
      if (priorRequest.digest !== proposed.digest ||
          priorRequest.transport !== shipment.transportId ||
          priorRequest.note !== proposed.note) {
        conflict('attribution_request_conflict',
          'the attribution requestId is already bound to different evidence or transport');
      }
      return { replayed: true, attribution: attributionView(priorRequest) };
    }

    const pending = ledger.pendingByDigest(proposed.digest);
    if (!pending) {
      throw new Problem(404, 'attribution_not_found', 'no pending attribution matches this message digest');
    }
    if (pending.status === 'resolved') {
      const existing = ledger.attributionByDigest(proposed.digest);
      conflict('attribution_already_resolved', 'this message has already been attributed to a transport', {
        transportId: existing?.transport ?? pending.resolved_transport ?? null,
      });
    }

    const candidates = JSON.parse(pending.candidates);
    if (!candidates.includes(shipment.transportId)) {
      conflict('attribution_target_not_candidate',
        'the chosen transport is not among the transports that could own this signed message',
        { candidates });
    }

    const envelope = parseEnvelope(JSON.parse(pending.wire));
    const leg = shipment.legsById.get(envelope.statement.legId);
    if (!leg || leg.deviceId !== envelope.statement.deviceId) {
      throw new Problem(403, 'outside_device_scope', 'the original message is not bound to this transport leg');
    }
    checkStatementWindow(envelope.statement, leg, now, registry.futureSkewMs);

    const receipt = intake(ledger, envelope, shipment, leg, {
      evidenceAt: pending.received_at,
      stateAt: now,
    });
    if (receipt.changed) {
      onQuarantine(shipment.transportId, leg.id, receipt.code, now);
    }

    const decision = ledger.saveAttribution({
      digest: proposed.digest,
      waybill: pending.waybill,
      transport: shipment.transportId,
      leg: leg.id,
      requestId: proposed.requestId,
      operator: operator.id,
      site: operator.site,
      note: proposed.note,
      recordedAt: now,
      outcome: receipt,
    });
    ledger.resolvePending(proposed.digest, {
      transport: shipment.transportId,
      at: now,
      requestId: proposed.requestId,
      resolver: operator.id,
      note: proposed.note,
    });

    const facts = {
      waybillId: pending.waybill,
      legId: leg.id,
      requestId: proposed.requestId,
      candidates,
      intakeDisposition: receipt.disposition,
      ...(receipt.code ? { code: receipt.code } : {}),
      note: proposed.note,
    };
    ledger.appendAudit(shipment.transportId, 'attribution_resolved', operator.id, now, {
      ...facts,
      digest: proposed.digest,
    });
    // Keep the other plausible transports auditable: their staff can see the
    // message was claimed elsewhere without the original being routed to them.
    for (const transportId of candidates) {
      if (transportId === shipment.transportId) continue;
      ledger.appendAudit(transportId, 'attribution_resolved', operator.id, now, {
        digest: proposed.digest,
        waybillId: pending.waybill,
        legId: leg.id,
        requestId: proposed.requestId,
        resolvedTransport: shipment.transportId,
        note: 'attributed to another reuse of the same external waybill',
      });
    }

    return { replayed: false, attribution: attributionView(decision) };
  });
}

// Body variant used by the top-level resource: the target transport is named in
// the request body as its exact transportId.
export function resolveAttributionByBody(registry, ledger, operator, payload, now, onQuarantine) {
  const proposed = attributionFields(payload, true);
  const shipment = registry.transports.get(proposed.transportId);
  if (!shipment) {
    throw new Problem(404, 'transport_not_found', 'the named transport identity is not registered');
  }
  return resolveAttribution(registry, ledger, operator, shipment, {
    requestId: proposed.requestId,
    digest: proposed.digest,
    note: proposed.note,
  }, now, onQuarantine);
}

import { recordReview, reviewView } from './chain/attestation.js';
import {
  attributionDetail, pendingQueue, resolveAttribution, resolveAttributionByBody,
} from './chain/attribution.js';
import { assessShipment } from './chain/observations.js';
import { ingestEvidence } from './chain/intake.js';
import { Ledger } from './local/store.js';
import { auditPage, canonicalEvidence, readEvidence } from './release/proof.js';
import { issuePermit, permitProof, permitView, redeemPermit, respondToQuarantine } from './release/permits.js';
import { Problem } from './wire/fields.js';
import {
  authenticateOperator, readRegistry, requireCapability, resolveTransportRef, transportSummary,
} from './wire/registry.js';

export function createGateway({ config, database, clock = Date.now }) {
  const registry = readRegistry(config);
  const ledger = new Ledger(database, registry.fingerprint);

  function authenticate(header) {
    return authenticateOperator(registry, header);
  }

  // Authorize against a path reference (transportId or unique external waybill).
  function authorized(header, ref, capability) {
    const operator = authenticate(header);
    const { shipment } = resolveTransportRef(registry, ref);
    requireCapability(operator, capability, shipment.sites);
    return { operator, shipment };
  }

  // Permit-scoped legacy routes still carry the external waybill in the path.
  // When that number is ambiguous, an exact permit id (the old release
  // credential) uniquely identifies the original transport and lets the
  // consignee continue without guessing the new identity.
  function authorizedForPermit(header, ref, permitId, capability) {
    const operator = authenticate(header);
    let shipment;
    try {
      shipment = resolveTransportRef(registry, ref).shipment;
    } catch (error) {
      if (error instanceof Problem && error.code === 'waybill_ambiguous' && permitId) {
        const row = ledger.permitByIdGlobal(permitId);
        const bound = row ? registry.transports.get(row.transport ?? row.shipment) : null;
        if (bound) shipment = bound;
      }
      if (!shipment) throw error;
    }
    requireCapability(operator, capability, shipment.sites);
    return { operator, shipment };
  }

  function quarantineCallback(transportId, legId, code, at) {
    respondToQuarantine(ledger, transportId, legId, code, at);
  }

  return {
    registry,

    close() {
      ledger.close();
    },

    ingest(wire) {
      const now = clock();
      return ingestEvidence(registry, ledger, wire, now, quarantineCallback);
    },

    review(header, shipmentRef, legId, body) {
      const { shipment, operator } = authorized(header, shipmentRef, 'witness');
      return recordReview(ledger, shipment, legId, operator, body, clock());
    },

    issue(header, shipmentRef, body) {
      const { shipment, operator } = authorized(header, shipmentRef, 'issue');
      return issuePermit(ledger, shipment, operator, body, registry.maxPermitTtlMs, clock());
    },

    redeem(header, shipmentRef, permitId, body) {
      const { shipment, operator } = authorizedForPermit(header, shipmentRef, permitId, 'redeem');
      return redeemPermit(ledger, shipment, operator, permitId, body, clock());
    },

    status(header, shipmentRef) {
      const { shipment } = authorized(header, shipmentRef, 'inspect');
      const now = clock();
      return ledger.read(() => {
        const assessment = assessShipment(ledger, shipment);
        const released = ledger.redeemedPermit(shipment.transportId);
        const latest = ledger.latestPermits(shipment.transportId, 1)[0];
        return {
          transportId: shipment.transportId,
          shipmentId: shipment.transportId,
          waybillId: shipment.id,
          origin: shipment.origin,
          destination: shipment.destination,
          evidenceEligible: assessment.eligible,
          operationalState: released ? 'released' : assessment.eligible ? 'eligible' : 'held',
          releaseDisputed: Boolean(released) && !assessment.eligible,
          releasedPermitId: released?.id ?? null,
          latestPermit: latest ? permitView(latest, now) : null,
          legs: assessment.evaluations.map((evaluation) => ({
            ...evaluation,
            review: reviewView(evaluation.review),
          })),
        };
      });
    },

    proof(header, shipmentRef, permitId) {
      const { shipment, operator } = authorizedForPermit(header, shipmentRef, permitId, 'inspect');
      const now = clock();
      return ledger.read(() => permitProof(ledger, shipment, permitId, now));
    },

    evidence(header, shipmentRef, legId, digest) {
      const { shipment } = authorized(header, shipmentRef, 'inspect');
      return readEvidence(ledger, shipment, legId, digest);
    },

    canonical(header, shipmentRef, legId, cursor, limit) {
      const { shipment } = authorized(header, shipmentRef, 'inspect');
      return canonicalEvidence(ledger, shipment, legId, cursor, limit);
    },

    audit(header, shipmentRef, cursor, limit) {
      const { shipment } = authorized(header, shipmentRef, 'inspect');
      return auditPage(ledger, shipment, cursor, limit);
    },

    // Discovery for callers that only know the reused external waybill number.
    waybill(header, waybillId) {
      const operator = authenticate(header);
      const matches = registry.waybills.get(waybillId) ?? [];
      if (matches.length === 0) {
        throw new Problem(404, 'waybill_not_found', 'no transport is registered under this external waybill');
      }
      const hasInspect = operator.capabilities.includes('inspect') ||
        operator.capabilities.includes('attribute');
      const inScope = matches.some((shipment) => shipment.sites.has(operator.site));
      if (!hasInspect || !inScope) {
        throw new Problem(403, 'operator_scope_denied',
          'the operator may not inspect transports of this waybill at their site');
      }
      return { waybillId, ambiguous: matches.length > 1, transports: matches.map(transportSummary) };
    },

    attributionQueue(header, limit) {
      const operator = authenticate(header);
      if (!operator.capabilities.includes('attribute')) {
        throw new Problem(403, 'operator_scope_denied', 'the attribution permission is required to list pending items');
      }
      return { items: pendingQueue(ledger, registry, limit) };
    },

    attributionDetail(header, digest) {
      const operator = authenticate(header);
      const detail = attributionDetail(ledger, registry, digest);
      const candidateSites = new Set();
      for (const candidate of detail.candidates) {
        const shipment = registry.transports.get(candidate.transportId);
        shipment?.sites.forEach((site) => candidateSites.add(site));
      }
      const allowed = operator.capabilities.includes('attribute') ||
        (operator.capabilities.includes('inspect') && candidateSites.has(operator.site));
      if (!allowed) {
        throw new Problem(403, 'operator_scope_denied', 'the operator may not review this attribution evidence');
      }
      return detail;
    },

    resolveAttribution(header, shipmentRef, body) {
      const { shipment, operator } = authorized(header, shipmentRef, 'attribute');
      return resolveAttribution(registry, ledger, operator, shipment, body, clock(), quarantineCallback);
    },

    resolveAttributionByBody(header, body) {
      const operator = authenticate(header);
      return resolveAttributionByBody(registry, ledger, operator, body, clock(), quarantineCallback);
    },

    // Exact permit credential lookup independent of the external waybill path.
    permitById(header, permitId) {
      const operator = authenticate(header);
      const row = ledger.read(() => ledger.permitByIdGlobal(permitId));
      if (!row) {
        throw new Problem(404, 'permit_not_found', 'the permit was not found');
      }
      const shipment = registry.transports.get(row.transport ?? row.shipment);
      requireCapability(operator, 'inspect', shipment.sites);
      const now = clock();
      return ledger.read(() => permitProof(ledger, shipment, permitId, now));
    },

    redeemById(header, permitId, body) {
      const operator = authenticate(header);
      const row = ledger.read(() => ledger.permitByIdGlobal(permitId));
      if (!row) {
        throw new Problem(404, 'permit_not_found', 'the permit was not found');
      }
      const shipment = registry.transports.get(row.transport ?? row.shipment);
      return redeemPermit(ledger, shipment, operator, permitId, body, clock());
    },
  };
}

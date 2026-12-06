import { DatabaseSync } from 'node:sqlite';
import { Problem } from '../wire/fields.js';
import { SCHEMA, SCHEMA_VERSION } from './schema.js';

function busy(error) {
  return error?.code === 'ERR_SQLITE_ERROR' && (error.errcode & 255) === 5;
}

export class Ledger {
  #db;
  #prepared = new Map();

  constructor(path, fingerprint) {
    this.#db = new DatabaseSync(path);
    try {
      this.#db.exec('PRAGMA busy_timeout = 1000; PRAGMA foreign_keys = ON');
      this.write(() => this.#bindRegistry(fingerprint));
      this.#db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL');
    } catch (error) {
      this.close();
      throw error;
    }
  }

  #bindRegistry(fingerprint) {
    const { user_version: version } = this.#db.prepare('PRAGMA user_version').get();
    if (version === 0) {
      const existing = this.#db.prepare("SELECT name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' LIMIT 1").get();
      if (existing) {
        throw new Error('database is not an empty or recognized gateway ledger');
      }
      this.#db.exec(SCHEMA);
      this.#db.prepare('INSERT INTO gateway_registry(slot, fingerprint) VALUES (1, ?)').run(fingerprint);
      this.#db.exec('PRAGMA user_version = ' + SCHEMA_VERSION);
      return;
    }
    if (version !== SCHEMA_VERSION) {
      throw new Error('gateway ledger version is unsupported: ' + version);
    }
    const stored = this.#db.prepare('SELECT fingerprint FROM gateway_registry WHERE slot = 1').get();
    if (stored?.fingerprint !== fingerprint) {
      throw new Error('registry differs from the configuration bound to this ledger');
    }
  }

  close() {
    this.#db.close();
    this.#prepared.clear();
  }

  #statement(sql) {
    let statement = this.#prepared.get(sql);
    if (!statement) {
      statement = this.#db.prepare(sql);
      this.#prepared.set(sql, statement);
    }
    return statement;
  }

  #transaction(begin, work) {
    let begun = false;
    try {
      this.#db.exec(begin);
      begun = true;
      const result = work();
      this.#db.exec('COMMIT');
      return result;
    } catch (error) {
      if (begun) {
        this.#db.exec('ROLLBACK');
      }
      if (busy(error)) {
        throw new Problem(503, 'ledger_busy', 'the ledger is busy; retry the same request');
      }
      throw error;
    }
  }

  write(work) {
    return this.#transaction('BEGIN IMMEDIATE', work);
  }

  read(work) {
    return this.#transaction('BEGIN', work);
  }

  evidenceByDigest(transport, leg, digest) {
    return this.#statement(`
      SELECT digest, slot, category, received_at FROM evidence
      WHERE transport = ? AND leg = ? AND digest = ?
    `).get(transport, leg, digest);
  }

  canonicalAt(transport, leg, slot) {
    return this.#statement(`
      SELECT digest, slot, received_at, wire FROM evidence
      WHERE transport = ? AND leg = ? AND slot = ? AND category = 'canonical'
    `).get(transport, leg, slot);
  }

  canonicalThrough(transport, leg, fromSlot, throughSlot, limit = 4096) {
    return this.#statement(`
      SELECT digest, slot, received_at, wire FROM evidence
      WHERE transport = ? AND leg = ? AND category = 'canonical' AND slot BETWEEN ? AND ?
      ORDER BY slot LIMIT ?
    `).all(transport, leg, fromSlot, throughSlot, limit);
  }

  canonicalSummary(transport, leg) {
    return this.#statement(`
      SELECT COUNT(*) AS count, MAX(slot) AS largest_slot FROM evidence
      WHERE transport = ? AND leg = ? AND category = 'canonical' AND slot >= 0
    `).get(transport, leg);
  }

  saveEvidence(transport, leg, envelope, slot, category, at) {
    const { signature, digest } = envelope;
    this.#statement(`
      INSERT INTO evidence (transport, leg, digest, slot, category, received_at, wire)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(transport, leg, digest, slot, category, at, JSON.stringify({ statement: envelope.statement, signature }));
  }

  quarantine(transport, leg) {
    return this.#statement(`
      SELECT triggering_digest, code, recorded_at FROM quarantine WHERE transport = ? AND leg = ?
    `).get(transport, leg);
  }

  holdLeg(transport, leg, digest, code, at) {
    this.#statement(`
      INSERT INTO quarantine(transport, leg, triggering_digest, code, recorded_at) VALUES (?, ?, ?, ?, ?)
    `).run(transport, leg, digest, code, at);
  }

  signedEvidence(transport, leg, digest) {
    return this.#statement(`
      SELECT digest, slot, category, received_at, wire FROM evidence
      WHERE transport = ? AND leg = ? AND digest = ?
    `).get(transport, leg, digest);
  }

  review(transport, leg) {
    return this.#statement('SELECT * FROM reviews WHERE transport = ? AND leg = ?').get(transport, leg);
  }

  saveReview(transport, leg, review) {
    this.#statement(`
      INSERT INTO reviews(transport, leg, request_id, operator, site, seal_digest, decision, note, recorded_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(transport, leg, review.requestId, review.operator, review.site, review.sealDigest,
      review.decision, review.note, review.recordedAt);
    return this.review(transport, leg);
  }

  activePermit(transport) {
    return this.#statement("SELECT * FROM permits WHERE transport = ? AND status = 'active'").get(transport);
  }

  redeemedPermit(transport) {
    return this.#statement("SELECT * FROM permits WHERE transport = ? AND status = 'redeemed'").get(transport);
  }

  permitByRequest(transport, requestId) {
    return this.#statement('SELECT * FROM permits WHERE transport = ? AND issue_request = ?').get(transport, requestId);
  }

  permit(transport, id) {
    return this.#statement('SELECT * FROM permits WHERE transport = ? AND id = ?').get(transport, id);
  }

  permitByIdGlobal(id) {
    return this.#statement('SELECT * FROM permits WHERE id = ?').get(id);
  }

  latestPermits(transport, limit) {
    return this.#statement(`
      SELECT * FROM permits WHERE transport = ? ORDER BY issued_at DESC, rowid DESC LIMIT ?
    `).all(transport, limit);
  }

  savePermit(transport, permit) {
    this.#statement(`
      INSERT INTO permits(id, transport, waybill, issue_request, issued_by, destination, ttl_ms, issued_at, expires_at, proof, status)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active')
    `).run(permit.id, transport, permit.waybill, permit.requestId, permit.issuedBy, permit.destination, permit.ttlMs,
      permit.issuedAt, permit.expiresAt, JSON.stringify(permit.proof));
    return this.permit(transport, permit.id);
  }

  finalizePermit(id, status, at) {
    const result = this.#statement(`
      UPDATE permits SET status = ?, finalized_at = ? WHERE id = ? AND status = 'active'
    `).run(status, at, id);
    if (result.changes !== 1) {
      throw new Error('cannot finalize a permit that no longer has an active state');
    }
  }

  redemption(id) {
    return this.#statement('SELECT * FROM redemptions WHERE permit = ?').get(id);
  }

  saveRedemption(id, requestId, operator, at) {
    this.#statement(`
      INSERT INTO redemptions(permit, request_id, operator, site, redeemed_at) VALUES (?, ?, ?, ?, ?)
    `).run(id, requestId, operator.id, operator.site, at);
    return this.redemption(id);
  }

  pendingByDigest(digest) {
    return this.#statement('SELECT * FROM attribution_pending WHERE digest = ?').get(digest);
  }

  pendingList(status, limit) {
    return this.#statement(`
      SELECT * FROM attribution_pending WHERE status = ? ORDER BY received_at ASC, rowid ASC LIMIT ?
    `).all(status, limit);
  }

  savePending(pending) {
    this.#statement(`
      INSERT INTO attribution_pending
        (digest, waybill, leg, device, wire, candidates, received_at, status)
      VALUES (?, ?, ?, ?, ?, ?, ?, 'pending')
    `).run(pending.digest, pending.waybill, pending.leg, pending.device, pending.wire,
      JSON.stringify(pending.candidates), pending.receivedAt);
  }

  resolvePending(digest, resolution) {
    const result = this.#statement(`
      UPDATE attribution_pending
      SET status = 'resolved', resolved_transport = ?, resolved_at = ?, resolution_request = ?,
          resolver = ?, note = ?
      WHERE digest = ? AND status = 'pending'
    `).run(resolution.transport, resolution.at, resolution.requestId, resolution.resolver, resolution.note, digest);
    if (result.changes !== 1) {
      throw new Error('attribution pending item is no longer open');
    }
  }

  attributionByRequest(operator, requestId) {
    return this.#statement(
      'SELECT * FROM attribution_decisions WHERE operator = ? AND request_id = ?'
    ).get(operator, requestId);
  }

  attributionByDigest(digest) {
    return this.#statement('SELECT * FROM attribution_decisions WHERE digest = ?').get(digest);
  }

  saveAttribution(decision) {
    const result = this.#statement(`
      INSERT INTO attribution_decisions
        (digest, waybill, transport, leg, request_id, operator, site, note, recorded_at, outcome)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(decision.digest, decision.waybill, decision.transport, decision.leg, decision.requestId,
      decision.operator, decision.site, decision.note, decision.recordedAt, JSON.stringify(decision.outcome));
    if (result.changes !== 1) {
      throw new Error('an attribution decision already exists for this digest');
    }
    return this.attributionByDigest(decision.digest);
  }

  appendAudit(transport, event, actor, at, facts) {
    this.#statement('INSERT INTO audit(transport, event, actor, at, facts) VALUES (?, ?, ?, ?, ?)')
      .run(transport, event, actor, at, JSON.stringify(facts));
  }

  auditAfter(transport, cursor, limit) {
    return this.#statement(`
      SELECT id, event, actor, at, facts FROM audit WHERE transport = ? AND id > ? ORDER BY id LIMIT ?
    `).all(transport, cursor, limit);
  }
}

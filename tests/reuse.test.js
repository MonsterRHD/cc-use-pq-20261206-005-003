import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { closeServer, listenLocally, requestGateway } from '../samples/client.js';
import { syntheticRoute } from '../samples/route.js';
import {
  DEMO_CLOCK, NEW_TRANSPORT, OLD_TRANSPORT, REUSE_WAYBILL, syntheticReuseRoute,
} from '../samples/reuse.js';
import { createGateway } from '../src/gateway.js';
import { gatewayServer } from '../src/local/http.js';
import { statementDigest, signingBytes, TRANSPORT_PROTOCOL } from '../src/wire/envelope.js';
import { readRegistry, resolveTransportRef } from '../src/wire/registry.js';
import { hasProblem } from './support.js';

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..');

function setupReuse(t) {
  const fx = syntheticReuseRoute();
  const folder = mkdtempSync(join(tmpdir(), 'reuse-gateway-'));
  let now = DEMO_CLOCK;
  const clock = () => now;
  const database = join(folder, 'ledger.sqlite');
  let gateway = createGateway({ config: fx.config, database, clock });
  t.after(() => {
    gateway?.close();
    rmSync(folder, { recursive: true, force: true });
  });
  return {
    fx, folder, database, clock,
    advance: (ms) => { now += ms; },
    get gateway() { return gateway; },
    restart(config = fx.config) {
      gateway.close();
      gateway = createGateway({ config, database, clock });
    },
    auth: fx.auth,
  };
}

function witnessCore(ctx, transportId, leg, sealMessage, authId, requestId) {
  return ctx.gateway.review(ctx.auth[authId], transportId, leg.id, {
    requestId,
    sealDigest: statementDigest(sealMessage.statement),
    decision: 'approve',
    note: '',
  });
}

// Drives the exact acceptance arc up to two issued permits: old v1 transport
// with one attributed overlapping backfill, new v2 transport explicit identity.
function completeBoth(ctx) {
  const { fx, gateway } = ctx;
  const oldWest = fx.oldWestStory(fx.oldTransport, fx.oldWest);
  const oldEast = fx.oldEastStory(fx.oldTransport, fx.oldEast);
  gateway.ingest(oldWest.seal);
  for (const message of oldWest.samples.slice(0, 3)) gateway.ingest(message);
  const pending = gateway.ingest(oldWest.ambiguous);
  assert.equal(pending.disposition, 'attribution_pending');
  const attribution = gateway.resolveAttribution(ctx.auth['clerk-old'], OLD_TRANSPORT, {
    requestId: 'attr-old-west', digest: pending.digest, note: 'overlap compliant backfill',
  });
  assert.equal(attribution.replayed, false);
  gateway.ingest(oldEast.seal);
  for (const message of oldEast.samples) gateway.ingest(message);
  witnessCore(ctx, OLD_TRANSPORT, fx.oldWest, oldWest.seal, 'hub-desk', 'review-old-west');
  witnessCore(ctx, OLD_TRANSPORT, fx.oldEast, oldEast.seal, 'market-desk', 'review-old-east');
  const oldIssue = gateway.issue(ctx.auth['clerk-old'], OLD_TRANSPORT, {
    requestId: 'issue-old', ttlMs: 600_000,
  });

  const newWest = fx.newWestStory(fx.newTransport, fx.newWest);
  const newEast = fx.newEastStory(fx.newTransport, fx.newEast);
  for (const message of [newWest.seal, ...newWest.samples]) {
    assert.equal(gateway.ingest(message).disposition, 'accepted');
  }
  for (const message of [newEast.seal, ...newEast.samples]) {
    assert.equal(gateway.ingest(message).disposition, 'accepted');
  }
  witnessCore(ctx, NEW_TRANSPORT, fx.newWest, newWest.seal, 'hub-desk', 'review-new-west');
  witnessCore(ctx, NEW_TRANSPORT, fx.newEast, newEast.seal, 'market-desk', 'review-new-east');
  const newIssue = gateway.issue(ctx.auth['clerk-new'], NEW_TRANSPORT, {
    requestId: 'issue-new', ttlMs: 600_000,
  });
  return {
    oldWest, oldEast, newWest, newEast, pending, attribution, oldIssue, newIssue,
  };
}

async function httpClient(t, ctx) {
  const server = gatewayServer(ctx.gateway);
  const baseUrl = await listenLocally(server);
  t.after(async () => { await closeServer(server); });
  return requestGateway(baseUrl);
}

test('reused external waybill ids keep unique transport identities and report ambiguity candidates', (t) => {
  const ctx = setupReuse(t);
  const registry = readRegistry(ctx.fx.config);
  assert.equal(registry.transports.size, 2);
  assert.deepEqual(
    [...registry.waybills.get(REUSE_WAYBILL)].map((shipment) => shipment.transportId).sort(),
    [OLD_TRANSPORT, NEW_TRANSPORT],
  );
  assert.equal(resolveTransportRef(registry, OLD_TRANSPORT).shipment.id, REUSE_WAYBILL);
  assert.equal(resolveTransportRef(registry, NEW_TRANSPORT).shipment.id, REUSE_WAYBILL);
  try {
    resolveTransportRef(registry, REUSE_WAYBILL);
    assert.fail('expected waybill_ambiguous');
  } catch (error) {
    assert.equal(error.code, 'waybill_ambiguous');
    assert.equal(error.status, 409);
    assert.equal(error.properties.waybillId, REUSE_WAYBILL);
    assert.deepEqual(
      error.properties.candidates.map((candidate) => candidate.transportId).sort(),
      [OLD_TRANSPORT, NEW_TRANSPORT],
    );
    assert.equal(error.properties.candidates[0].legs.length, 2);
  }
  assert.throws(() => resolveTransportRef(registry, 'missing-waybill'),
    hasProblem('shipment_not_found', 404));

  // A registry without explicit transportId keeps the legacy identity = waybill id.
  const legacy = readRegistry(syntheticRoute().config);
  assert.equal(legacy.transports.get('fruit-route').transportId, 'fruit-route');
  assert.equal(legacy.waybills.get('fruit-route').length, 1);
});

test('upgraded v2 signatures canonically name and route to the exact transport', (t) => {
  const ctx = setupReuse(t);
  const { fx, gateway } = ctx;
  const west = fx.newWestStory(fx.newTransport, fx.newWest);
  const canonical = signingBytes(west.samples[0].statement).toString('utf8');
  assert.ok(canonical.startsWith('coldchain-gateway:signed-envelope:v2\n'));
  assert.match(canonical,
    /"protocol":"coldchain.evidence.v2","shipmentId":"WB-REUSE-001","transportId":"T-WBREUSE-DAY2"/);
  for (const message of [west.seal, ...west.samples]) {
    assert.equal(gateway.ingest(message).disposition, 'accepted');
  }
  const status = gateway.status(ctx.auth['clerk-new'], NEW_TRANSPORT);
  assert.equal(status.transportId, NEW_TRANSPORT);
  assert.equal(status.waybillId, REUSE_WAYBILL);
  assert.equal(status.legs[0].evidence.sampleCount, 3);
  assert.equal(gateway.attributionQueue(ctx.auth['clerk-new'], 25).items.length, 0);

  const unknownTransport = {
    protocol: TRANSPORT_PROTOCOL,
    shipmentId: REUSE_WAYBILL,
    transportId: 'T-GHOST',
    legId: 'west',
    deviceId: 'probe-a',
    capturedAt: fx.newWest.startsAt + 30_000,
    kind: 'sample',
    payload: { seq: 0, temperatureMilliC: 13_000, humidityMilliPct: 80_000 },
  };
  assert.throws(() => gateway.ingest(fx.signed(unknownTransport)),
    hasProblem('outside_device_scope', 403));

  const mismatchedWaybill = { ...unknownTransport, transportId: NEW_TRANSPORT, shipmentId: 'WB-OTHER' };
  assert.throws(() => gateway.ingest(fx.signed(mismatchedWaybill)),
    hasProblem('waybill_identity_mismatch', 403));
  assert.equal(gateway.status(ctx.auth['clerk-new'], NEW_TRANSPORT).legs[0].evidence.sampleCount, 3);
});

test('an overlapping legacy message waits for attribution regardless of slot presence', (t) => {
  const ctx = setupReuse(t);
  const { fx, gateway } = ctx;
  const story = fx.oldWestStory(fx.oldTransport, fx.oldWest);
  gateway.ingest(story.seal);
  for (const message of story.samples.slice(0, 3)) gateway.ingest(message);
  const pending = gateway.ingest(story.ambiguous);
  assert.equal(pending.disposition, 'attribution_pending');
  assert.equal(pending.code, 'attribution_required');
  assert.deepEqual(pending.candidates, [OLD_TRANSPORT, NEW_TRANSPORT]);

  const oldStatus = gateway.status(ctx.auth['clerk-old'], OLD_TRANSPORT);
  assert.deepEqual(oldStatus.legs[0].evidence.missing, [{ from: 3, through: 3 }]);
  assert.equal(oldStatus.legs[0].evidence.sampleCount, 3);
  const newStatus = gateway.status(ctx.auth['clerk-new'], NEW_TRANSPORT);
  assert.equal(newStatus.legs[0].evidence.sampleCount, 0);

  const replay = gateway.ingest(story.ambiguous);
  assert.equal(replay.disposition, 'attribution_pending');
  assert.equal(replay.receivedAt, pending.receivedAt);

  // A fresh overlapping sequence that no transport has committed also waits:
  // sequence occupancy is never used to pick the owner.
  const extra = fx.sample(fx.oldTransport, fx.oldWest, 7, 150_000);
  const extraReceipt = gateway.ingest(extra);
  assert.equal(extraReceipt.disposition, 'attribution_pending');
  const queue = gateway.attributionQueue(ctx.auth['clerk-old'], 25);
  assert.equal(queue.items.length, 2);
  assert.equal(queue.items[0].digest, pending.digest);

  const detail = gateway.attributionDetail(ctx.auth['hub-desk'], pending.digest);
  assert.equal(detail.envelope.signature, story.ambiguous.signature);
  assert.equal(detail.envelope.statement.protocol, 'coldchain.evidence.v1');
  assert.equal(detail.decision, null);
  assert.equal(gateway.attributionDetail(ctx.auth['depot-reader'], pending.digest).digest, pending.digest);
});

test('attribution needs the explicit permission and resolves the untouched original once', (t) => {
  const ctx = setupReuse(t);
  const { fx, gateway } = ctx;
  const story = fx.oldWestStory(fx.oldTransport, fx.oldWest);
  gateway.ingest(story.seal);
  for (const message of story.samples.slice(0, 3)) gateway.ingest(message);
  const pending = gateway.ingest(story.ambiguous);
  const body = { requestId: 'attr-1', digest: pending.digest, note: 'overlap backfill' };

  assert.throws(() => gateway.resolveAttribution(ctx.auth['depot-reader'], OLD_TRANSPORT, body),
    hasProblem('operator_scope_denied', 403));
  assert.throws(() => gateway.resolveAttribution(ctx.auth['hub-desk'], OLD_TRANSPORT, body),
    hasProblem('operator_scope_denied', 403));
  assert.throws(() => gateway.resolveAttribution(ctx.auth['clerk-old'], OLD_TRANSPORT,
    { ...body, digest: '0'.repeat(64) }), hasProblem('attribution_not_found', 404));

  const result = gateway.resolveAttribution(ctx.auth['clerk-old'], OLD_TRANSPORT, body);
  assert.equal(result.replayed, false);
  assert.equal(result.attribution.transportId, OLD_TRANSPORT);
  assert.equal(result.attribution.operator, 'clerk-old');
  assert.equal(result.attribution.intake.disposition, 'accepted');

  const evidence = gateway.evidence(ctx.auth['hub-desk'], OLD_TRANSPORT, 'west', pending.digest);
  assert.equal(evidence.category, 'canonical');
  assert.equal(evidence.signature, story.ambiguous.signature);
  assert.equal(evidence.statement.shipmentId, REUSE_WAYBILL);
  assert.equal(evidence.statement.transportId, undefined);

  // A later re-transmission of the same resolved envelope is a duplicate of the
  // admitted evidence, not a new pending item.
  const resend = gateway.ingest(story.ambiguous);
  assert.equal(resend.disposition, 'duplicate');
  assert.equal(resend.originalDisposition, 'accepted');
  assert.equal(resend.receivedAt, pending.receivedAt);

  const again = gateway.resolveAttribution(ctx.auth['clerk-old'], OLD_TRANSPORT, body);
  assert.equal(again.replayed, true);
  assert.deepEqual(again.attribution, result.attribution);

  assert.throws(() => gateway.resolveAttribution(ctx.auth['clerk-old'], OLD_TRANSPORT,
    { ...body, note: 'changed reason' }), hasProblem('attribution_request_conflict', 409));
  assert.throws(() => gateway.resolveAttribution(ctx.auth['clerk-old'], OLD_TRANSPORT,
    { requestId: 'attr-2', digest: pending.digest, note: '' }),
    hasProblem('attribution_already_resolved', 409));

  assert.equal(gateway.attributionQueue(ctx.auth['clerk-old'], 25).items.length, 0);
  const detail = gateway.attributionDetail(ctx.auth['clerk-old'], pending.digest);
  assert.equal(detail.status, 'resolved');
  assert.equal(detail.decision.transportId, OLD_TRANSPORT);
  const west = gateway.status(ctx.auth['clerk-old'], OLD_TRANSPORT).legs[0];
  assert.equal(west.evidence.sampleCount, 4);
  assert.equal(west.evidence.manifestMatches, true);
});

test('both reused transports release independently and the exact permit credential works under ambiguity', (t) => {
  const ctx = setupReuse(t);
  const { oldIssue, newIssue, pending } = completeBoth(ctx);
  const { gateway } = ctx;

  assert.throws(() => gateway.status(ctx.auth['clerk-old'], REUSE_WAYBILL),
    hasProblem('waybill_ambiguous', 409));
  assert.throws(() => gateway.issue(ctx.auth['clerk-old'], REUSE_WAYBILL,
    { requestId: 'should-fail', ttlMs: 60_000 }), hasProblem('waybill_ambiguous', 409));
  assert.throws(() => gateway.audit(ctx.auth['clerk-old'], REUSE_WAYBILL, 0, 25),
    hasProblem('waybill_ambiguous', 409));
  const discovered = gateway.waybill(ctx.auth['clerk-new'], REUSE_WAYBILL);
  assert.deepEqual(discovered.transports.map((item) => item.transportId).sort(),
    [OLD_TRANSPORT, NEW_TRANSPORT]);

  // Old consignee presents the exact permit id while the waybill ref is ambiguous:
  // the nested route falls back to the permit's own transport.
  const oldRedeem = gateway.redeem(ctx.auth['market-desk'], REUSE_WAYBILL,
    oldIssue.permit.id, { requestId: 'recv-old-nested' });
  assert.equal(oldRedeem.permit.status, 'redeemed');
  assert.equal(oldRedeem.redemption.site, 'market');
  const globalProof = gateway.permitById(ctx.auth['market-desk'], oldIssue.permit.id);
  assert.equal(globalProof.permit.shipmentId, OLD_TRANSPORT);
  assert.equal(globalProof.proof.body.transportId, OLD_TRANSPORT);
  assert.equal(globalProof.proof.body.waybillId, REUSE_WAYBILL);
  const globalRedeemReplay = gateway.redeemById(ctx.auth['market-desk'], oldIssue.permit.id,
    { requestId: 'recv-old-nested' });
  assert.equal(globalRedeemReplay.replayed, true);

  const newRedeem = gateway.redeem(ctx.auth['market-desk'], NEW_TRANSPORT,
    newIssue.permit.id, { requestId: 'recv-new' });
  assert.equal(newRedeem.permit.status, 'redeemed');

  const oldStatus = gateway.status(ctx.auth['clerk-old'], OLD_TRANSPORT);
  const newStatus = gateway.status(ctx.auth['clerk-new'], NEW_TRANSPORT);
  assert.equal(oldStatus.operationalState, 'released');
  assert.equal(newStatus.operationalState, 'released');
  assert.notEqual(oldStatus.releasedPermitId, newStatus.releasedPermitId);
  assert.notEqual(oldIssue.permit.proofDigest, newIssue.permit.proofDigest);
  assert.deepEqual(oldStatus.legs.map((leg) => [leg.legId, leg.evidence.sampleCount, leg.review.decision]),
    [['west', 4, 'approve'], ['east', 3, 'approve']]);
  assert.deepEqual(newStatus.legs.map((leg) => [leg.legId, leg.evidence.sampleCount, leg.review.decision]),
    [['west', 3, 'approve'], ['east', 3, 'approve']]);

  const oldAudit = gateway.audit(ctx.auth['clerk-old'], OLD_TRANSPORT, 0, 100).entries.map((e) => e.event);
  assert.ok(oldAudit.includes('attribution_pending'));
  assert.ok(oldAudit.includes('attribution_resolved'));
  assert.ok(oldAudit.includes('permit_redeemed'));
  const newAudit = gateway.audit(ctx.auth['clerk-new'], NEW_TRANSPORT, 0, 100).entries;
  assert.ok(newAudit.some((e) => e.event === 'attribution_pending'));
  assert.ok(newAudit.some((e) => e.event === 'attribution_resolved' &&
    e.facts.digest === pending.digest && e.facts.resolvedTransport === OLD_TRANSPORT));

  // A credential whose permit is already redeemed cannot be used by another request.
  assert.throws(() => gateway.redeemById(ctx.auth['market-desk'], oldIssue.permit.id,
    { requestId: 'different-recv' }), hasProblem('permit_already_redeemed', 409));
});

test('pending items and attribution decisions survive a ledger restart', (t) => {
  const ctx = setupReuse(t);
  const { fx } = ctx;
  const story = fx.oldWestStory(fx.oldTransport, fx.oldWest);
  ctx.gateway.ingest(story.seal);
  for (const message of story.samples.slice(0, 3)) ctx.gateway.ingest(message);
  const pending = ctx.gateway.ingest(story.ambiguous);

  ctx.restart();
  const queue = ctx.gateway.attributionQueue(ctx.auth['clerk-old'], 25);
  assert.equal(queue.items.length, 1);
  assert.equal(queue.items[0].digest, pending.digest);

  const result = ctx.gateway.resolveAttribution(ctx.auth['clerk-old'], OLD_TRANSPORT, {
    requestId: 'attr-after-restart', digest: pending.digest, note: 'after restart',
  });
  assert.equal(result.replayed, false);
  assert.equal(result.attribution.intake.disposition, 'accepted');

  ctx.restart();
  const detail = ctx.gateway.attributionDetail(ctx.auth['clerk-old'], pending.digest);
  assert.equal(detail.status, 'resolved');
  const replay = ctx.gateway.resolveAttribution(ctx.auth['clerk-old'], OLD_TRANSPORT, {
    requestId: 'attr-after-restart', digest: pending.digest, note: 'after restart',
  });
  assert.equal(replay.replayed, true);
  const evidence = ctx.gateway.evidence(ctx.auth['hub-desk'], OLD_TRANSPORT, 'west', pending.digest);
  assert.equal(evidence.category, 'canonical');
});

test('HTTP exposes discovery, queue, nested and body attribution and global permit routes', async (t) => {
  const ctx = setupReuse(t);
  const client = await httpClient(t, ctx);
  const waybillPath = '/v1/waybills/' + REUSE_WAYBILL;

  assert.equal((await client(waybillPath)).status, 401);
  const discovered = await client(waybillPath, { auth: ctx.auth['clerk-old'] });
  assert.equal(discovered.status, 200);
  assert.equal(discovered.body.transports.length, 2);
  assert.equal((await client('/v1/waybills/NO-SUCH', { auth: ctx.auth['clerk-old'] })).status, 404);

  assert.equal((await client('/v1/attributions/pending', { auth: ctx.auth['depot-reader'] })).status, 403);
  assert.equal((await client('/v1/attributions/pending', { auth: ctx.auth['clerk-old'] })).status, 200);
  assert.equal((await client('/v1/permits/'.padEnd(41, '0'), { auth: ctx.auth['market-desk'] })).status, 404);

  const story = ctx.fx.oldWestStory(ctx.fx.oldTransport, ctx.fx.oldWest);
  const first = await client('/v1/messages', { method: 'POST', data: story.ambiguous });
  assert.equal(first.status, 202);
  assert.equal(first.body.disposition, 'attribution_pending');

  const extra = ctx.fx.sample(ctx.fx.oldTransport, ctx.fx.oldWest, 7, 150_000);
  const second = await client('/v1/messages', { method: 'POST', data: extra });
  assert.equal(second.status, 202);

  const detail = await client('/v1/attributions/' + first.body.digest, { auth: ctx.auth['hub-desk'] });
  assert.equal(detail.status, 200);
  assert.equal(detail.body.envelope.signature, story.ambiguous.signature);

  // Nested resolution against the actual transport identity.
  const nested = await client('/v1/shipments/' + OLD_TRANSPORT + '/attributions', {
    method: 'POST',
    auth: ctx.auth['clerk-old'],
    data: { requestId: 'http-attr-1', digest: first.body.digest, note: 'nested route' },
  });
  assert.equal(nested.status, 201, JSON.stringify(nested.body));
  const nestedRetry = await client('/v1/shipments/' + OLD_TRANSPORT + '/attributions', {
    method: 'POST',
    auth: ctx.auth['clerk-old'],
    data: { requestId: 'http-attr-1', digest: first.body.digest, note: 'nested route' },
  });
  assert.equal(nestedRetry.status, 200);
  assert.equal(nestedRetry.body.replayed, true);

  // Top-level body route names the transport explicitly; a second clerk may act
  // because they hold the attribute permission at the shared origin site.
  const bodyResolved = await client('/v1/attributions', {
    method: 'POST',
    auth: ctx.auth['clerk-new'],
    data: { requestId: 'http-attr-2', digest: second.body.digest, transportId: OLD_TRANSPORT, note: 'body route' },
  });
  assert.equal(bodyResolved.status, 201, JSON.stringify(bodyResolved.body));
  assert.equal(bodyResolved.body.attribution.transportId, OLD_TRANSPORT);
  const badTarget = await client('/v1/attributions', {
    method: 'POST',
    auth: ctx.auth['clerk-new'],
    data: { requestId: 'http-attr-3', digest: second.body.digest, transportId: 'T-GHOST', note: '' },
  });
  assert.equal(badTarget.status, 404);

  const queue = await client('/v1/attributions/pending', { auth: ctx.auth['clerk-old'] });
  assert.equal(queue.body.items.length, 0);

  // Ambiguous external reference on the status route carries the candidates.
  const ambiguous = await client('/v1/shipments/' + REUSE_WAYBILL, { auth: ctx.auth['clerk-old'] });
  assert.equal(ambiguous.status, 409);
  assert.equal(ambiguous.body.error, 'waybill_ambiguous');
  assert.equal(ambiguous.body.candidates.length, 2);
});

test('offline CLI verifies both reused transports, including attributed v1 and explicit v2 evidence', (t) => {
  const ctx = setupReuse(t);
  const { oldIssue, newIssue } = completeBoth(ctx);
  const configPath = join(ctx.folder, 'registry.json');
  writeFileSync(configPath, JSON.stringify(ctx.fx.config));

  function bundle(transportId, legs, permitId, authId) {
    const proofPackage = ctx.gateway.proof(ctx.auth[authId], transportId, permitId);
    const evidence = Object.fromEntries(legs.map((leg) => [
      leg.id,
      ctx.gateway.canonical(ctx.auth[authId], transportId, leg.id, -2, 100).evidence,
    ]));
    return { permit: proofPackage.permit, proof: proofPackage.proof, evidence };
  }

  const oldBundle = join(ctx.folder, 'old-bundle.json');
  writeFileSync(oldBundle, JSON.stringify(bundle(
    OLD_TRANSPORT, ctx.fx.oldTransport.legs, oldIssue.permit.id, 'clerk-old')));
  const oldCli = spawnSync(process.execPath,
    ['src/main.js', '--config', configPath, '--verify', oldBundle],
    { encoding: 'utf8', cwd: repoRoot });
  assert.equal(oldCli.status, 0, oldCli.stderr);
  assert.deepEqual(JSON.parse(oldCli.stdout), {
    shipmentId: OLD_TRANSPORT, proofDigest: oldIssue.permit.proofDigest, verifiedLegs: 2,
  });

  const newBundle = join(ctx.folder, 'new-bundle.json');
  writeFileSync(newBundle, JSON.stringify(bundle(
    NEW_TRANSPORT, ctx.fx.newTransport.legs, newIssue.permit.id, 'clerk-new')));
  const newCli = spawnSync(process.execPath,
    ['src/main.js', '--config', configPath, '--verify', newBundle],
    { encoding: 'utf8', cwd: repoRoot });
  assert.equal(newCli.status, 0, newCli.stderr);
  assert.deepEqual(JSON.parse(newCli.stdout), {
    shipmentId: NEW_TRANSPORT, proofDigest: newIssue.permit.proofDigest, verifiedLegs: 2,
  });
});

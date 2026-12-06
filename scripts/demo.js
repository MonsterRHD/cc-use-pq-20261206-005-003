import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { closeServer, listenLocally, requestGateway } from '../samples/client.js';
import {
  DEMO_CLOCK, NEW_TRANSPORT, OLD_TRANSPORT, REUSE_WAYBILL, syntheticReuseRoute,
} from '../samples/reuse.js';
import { createGateway } from '../src/gateway.js';
import { gatewayServer } from '../src/local/http.js';
import { statementDigest } from '../src/wire/envelope.js';
import { verifyHistoricalEvidence } from '../src/release/verify.js';

// End-to-end acceptance story for reused external waybill numbers:
//  1. two clerks register two transports sharing one waybill number;
//  2. old v1 probes backfill yesterday's transport, new v2 probes name today's;
//  3. one overlapping old message is parked for attribution and then resolved
//     by an authorized clerk against the preserved original evidence;
//  4. both transports finish seals, arrival witnesses and permit redemption;
//  5. the old consignee redeems with the exact permit credential while the
//     external waybill reference stays ambiguous.
const fx = syntheticReuseRoute();
const folder = await mkdtemp(join(tmpdir(), 'coldchain-reuse-demo-'));
let gateway;
let server;
const report = { waybillId: REUSE_WAYBILL, steps: [], transports: [] };

try {
  gateway = createGateway({
    config: fx.config,
    database: join(folder, 'ledger.sqlite'),
    clock: () => DEMO_CLOCK,
  });
  server = gatewayServer(gateway);
  const api = requestGateway(await listenLocally(server));

  async function post(path, data, auth, expected) {
    const response = await api(path, { method: 'POST', data, auth });
    if (expected !== undefined) {
      assert.equal(response.status, expected, JSON.stringify(response.body, null, 2));
    }
    return response;
  }
  async function get(path, auth, expected) {
    const response = await api(path, { auth });
    if (expected !== undefined) {
      assert.equal(response.status, expected, JSON.stringify(response.body, null, 2));
    }
    return response;
  }

  const oldAuth = fx.auth['clerk-old'];
  const newAuth = fx.auth['clerk-new'];
  const hubAuth = fx.auth['hub-desk'];
  const marketAuth = fx.auth['market-desk'];
  const readerAuth = fx.auth['depot-reader'];

  // --- 1. Two clerk registrations share the external waybill number ----------
  const waybill = await get('/v1/waybills/' + REUSE_WAYBILL, oldAuth, 200);
  assert.equal(waybill.body.ambiguous, true);
  assert.deepEqual(
    waybill.body.transports.map((transport) => transport.transportId).sort(),
    [NEW_TRANSPORT, OLD_TRANSPORT].sort(),
  );
  const ambiguousStatus = await get('/v1/shipments/' + REUSE_WAYBILL, oldAuth);
  assert.equal(ambiguousStatus.status, 409);
  assert.equal(ambiguousStatus.body.error, 'waybill_ambiguous');
  assert.deepEqual(
    ambiguousStatus.body.candidates.map((candidate) => candidate.transportId).sort(),
    [NEW_TRANSPORT, OLD_TRANSPORT].sort(),
  );
  report.steps.push('两位业务员分别登记同号运单，外部运单号存在两个运输身份');

  // --- 2. Old firmware (v1) backfills the day-1 transport --------------------
  const oldWest = fx.oldWestStory(fx.oldTransport, fx.oldWest);
  const oldEast = fx.oldEastStory(fx.oldTransport, fx.oldEast);

  await post('/v1/messages', oldWest.seal, undefined, 201);
  for (const message of [oldWest.samples[0], oldWest.samples[1], oldWest.samples[2]]) {
    await post('/v1/messages', message, undefined, 201);
  }

  // The seq-3 capture sits inside both west registration windows: it must wait
  // for attribution proof even though the old seal commits that sequence.
  const pending = await post('/v1/messages', oldWest.ambiguous, undefined, 202);
  assert.equal(pending.body.disposition, 'attribution_pending');
  const pendingDigest = pending.body.digest;
  assert.deepEqual(pending.body.candidates, [OLD_TRANSPORT, NEW_TRANSPORT]);
  const pendingReplay = await post('/v1/messages', oldWest.ambiguous, undefined, 202);
  assert.equal(pendingReplay.body.receivedAt, pending.body.receivedAt);

  const oldBefore = await get('/v1/shipments/' + OLD_TRANSPORT, oldAuth, 200);
  const oldWestBefore = oldBefore.body.legs.find((leg) => leg.legId === 'west');
  assert.deepEqual(oldWestBefore.evidence.missing, [{ from: 3, through: 3 }]);
  assert.equal(oldWestBefore.evidence.sampleCount, 3);
  const newEmpty = await get('/v1/shipments/' + NEW_TRANSPORT, newAuth, 200);
  assert.equal(newEmpty.body.legs[0].evidence.sampleCount, 0);
  report.steps.push('旧设备 v1 补报按签名时间归入第一天运输；重叠窗口的一笔来件进入待核');

  // The pending item is reviewable from the preserved original signature.
  const queue = await get('/v1/attributions/pending', oldAuth, 200);
  assert.equal(queue.body.items.length, 1);
  assert.equal(queue.body.items[0].digest, pendingDigest);
  const detail = await get('/v1/attributions/' + pendingDigest, hubAuth, 200);
  assert.equal(detail.body.envelope.signature, oldWest.ambiguous.signature);
  assert.equal(detail.body.envelope.statement.protocol, 'coldchain.evidence.v1');
  assert.equal(detail.body.envelope.statement.transportId, undefined);

  // Manual confirmation needs the explicit attribute permission.
  const deniedReader = await post(
    '/v1/shipments/' + OLD_TRANSPORT + '/attributions',
    { requestId: 'attr-denied-reader', digest: pendingDigest, note: 'try' },
    readerAuth,
  );
  assert.equal(deniedReader.status, 403);
  assert.equal(deniedReader.body.error, 'operator_scope_denied');
  const deniedWitness = await post(
    '/v1/shipments/' + OLD_TRANSPORT + '/attributions',
    { requestId: 'attr-denied-witness', digest: pendingDigest, note: 'try' },
    hubAuth,
  );
  assert.equal(deniedWitness.status, 403);

  // --- 3. Authorized attribution resolves exactly the provable pending item --
  const attribution = {
    requestId: 'attr-old-west-seq3',
    digest: pendingDigest,
    note: '换班重叠窗口内第一天 west 段的合规补报，且第一天封签清单承诺该序号',
  };
  const resolved = await post(
    '/v1/shipments/' + OLD_TRANSPORT + '/attributions', attribution, oldAuth, 201,
  );
  assert.equal(resolved.body.replayed, false);
  assert.equal(resolved.body.attribution.transportId, OLD_TRANSPORT);
  assert.equal(resolved.body.attribution.operator, 'clerk-old');
  assert.equal(resolved.body.attribution.intake.disposition, 'accepted');
  const resolvedReplay = await post(
    '/v1/shipments/' + OLD_TRANSPORT + '/attributions', attribution, oldAuth, 200,
  );
  assert.equal(resolvedReplay.body.replayed, true);
  assert.deepEqual(
    resolvedReplay.body.attribution,
    resolved.body.attribution,
  );

  // The unchanged original is now canonical evidence of the OLD transport.
  const admitted = await get(
    '/v1/shipments/' + OLD_TRANSPORT + '/legs/west/evidence/' + pendingDigest, hubAuth, 200,
  );
  assert.equal(admitted.body.category, 'canonical');
  assert.equal(admitted.body.signature, oldWest.ambiguous.signature);
  assert.equal(admitted.body.digest, pendingDigest);
  const queueAfter = await get('/v1/attributions/pending', oldAuth, 200);
  assert.equal(queueAfter.body.items.length, 0);
  const detailAfter = await get('/v1/attributions/' + pendingDigest, oldAuth, 200);
  assert.equal(detailAfter.body.status, 'resolved');
  assert.equal(detailAfter.body.decision.transportId, OLD_TRANSPORT);
  report.steps.push('有 attribute 权限的业务员凭原始签名证据解除待核，原文未被改写或重签');

  // The rest of the old east leg is uniquely time-bound to the day-1 route.
  await post('/v1/messages', oldEast.seal, undefined, 201);
  for (const message of oldEast.samples) {
    await post('/v1/messages', message, undefined, 201);
  }

  // --- 4. Upgraded probes sign v2 envelopes naming the new transport ---------
  const newWest = fx.newWestStory(fx.newTransport, fx.newWest);
  const newEast = fx.newEastStory(fx.newTransport, fx.newEast);
  await post('/v1/messages', newWest.seal, undefined, 201);
  for (const message of [newWest.samples[2], newWest.samples[0], newWest.samples[1]]) {
    const receipt = await post('/v1/messages', message, undefined, 201);
    assert.equal(receipt.body.disposition, 'accepted');
  }
  await post('/v1/messages', newEast.seal, undefined, 201);
  for (const message of newEast.samples) {
    await post('/v1/messages', message, undefined, 201);
  }
  const queueFinal = await get('/v1/attributions/pending', oldAuth, 200);
  assert.equal(queueFinal.body.items.length, 0);
  report.steps.push('升级探头的 v2 新签名显式携带第二天运输身份，直接归入新运单');

  // --- 5. Arrival witnesses for both transports -----------------------------
  async function witness(transportId, leg, sealMessage, auth, requestId) {
    const response = await post(
      `/v1/shipments/${transportId}/legs/${leg.id}/review`,
      {
        requestId,
        sealDigest: statementDigest(sealMessage.statement),
        decision: 'approve',
        note: '',
      },
      auth,
      201,
    );
    return response.body.review;
  }
  const oldWestWitness = await witness(OLD_TRANSPORT, fx.oldWest, oldWest.seal, hubAuth,
    'review-' + OLD_TRANSPORT + '-west');
  const oldEastWitness = await witness(OLD_TRANSPORT, fx.oldEast, oldEast.seal, marketAuth,
    'review-' + OLD_TRANSPORT + '-east');
  const newWestWitness = await witness(NEW_TRANSPORT, fx.newWest, newWest.seal, hubAuth,
    'review-' + NEW_TRANSPORT + '-west');
  const newEastWitness = await witness(NEW_TRANSPORT, fx.newEast, newEast.seal, marketAuth,
    'review-' + NEW_TRANSPORT + '-east');

  // --- 6. Issue permits through the actual transport identities --------------
  const ambiguousIssue = await post(
    '/v1/shipments/' + REUSE_WAYBILL + '/permits',
    { requestId: 'issue-ambiguous', ttlMs: 600_000 },
    oldAuth,
  );
  assert.equal(ambiguousIssue.status, 409);
  assert.equal(ambiguousIssue.body.error, 'waybill_ambiguous');

  const issueOld = await post(
    '/v1/shipments/' + OLD_TRANSPORT + '/permits',
    { requestId: 'issue-old-1', ttlMs: 600_000 },
    oldAuth, 201,
  );
  const permitOld = issueOld.body.permit;
  const issueNew = await post(
    '/v1/shipments/' + NEW_TRANSPORT + '/permits',
    { requestId: 'issue-new-1', ttlMs: 600_000 },
    newAuth, 201,
  );
  const permitNew = issueNew.body.permit;
  assert.notEqual(permitOld.id, permitNew.id);
  assert.notEqual(permitOld.proofDigest, permitNew.proofDigest);
  assert.equal(permitOld.shipmentId, OLD_TRANSPORT);
  assert.equal(permitNew.shipmentId, NEW_TRANSPORT);

  // --- 7. The old consignee still settles with the exact old permit credential
  // while callers that only know the reused waybill are told to add identity.
  const oldProofViaWaybill = await get(
    `/v1/shipments/${REUSE_WAYBILL}/permits/${permitOld.id}`, marketAuth, 200,
  );
  assert.equal(oldProofViaWaybill.body.permit.id, permitOld.id);
  const globalProof = await get(`/v1/permits/${permitOld.id}`, marketAuth, 200);
  assert.equal(globalProof.body.proof.body.transportId, OLD_TRANSPORT);
  assert.equal(globalProof.body.proof.body.waybillId, REUSE_WAYBILL);

  const redeemOld = await post(
    `/v1/permits/${permitOld.id}/redeem`,
    { requestId: 'recv-old-1' },
    marketAuth, 201,
  );
  assert.equal(redeemOld.body.permit.status, 'redeemed');
  assert.equal(redeemOld.body.redemption.site, 'market');
  const redeemOldRetry = await post(
    `/v1/permits/${permitOld.id}/redeem`,
    { requestId: 'recv-old-1' },
    marketAuth, 200,
  );
  assert.equal(redeemOldRetry.body.replayed, true);

  const redeemNew = await post(
    `/v1/shipments/${NEW_TRANSPORT}/permits/${permitNew.id}/redeem`,
    { requestId: 'recv-new-1' },
    marketAuth, 201,
  );
  assert.equal(redeemNew.body.permit.status, 'redeemed');
  report.steps.push('两票分别签发并核销放行凭据；旧收货人凭确切旧凭据在原运输办理成功');

  // --- 8. Independent offline re-verification of both issued proof bundles ----
  function bundleFor(transportId, legs, permitId, auth) {
    const proofPackage = gateway.proof(auth, transportId, permitId);
    const evidence = Object.fromEntries(legs.map((leg) => [
      leg.id,
      gateway.canonical(auth, transportId, leg.id, -2, 100).evidence,
    ]));
    return { permit: proofPackage.permit, proof: proofPackage.proof, evidence };
  }
  const verifiedOld = verifyHistoricalEvidence(
    fx.config, bundleFor(OLD_TRANSPORT, fx.oldTransport.legs, permitOld.id, oldAuth),
  );
  const verifiedNew = verifyHistoricalEvidence(
    fx.config, bundleFor(NEW_TRANSPORT, fx.newTransport.legs, permitNew.id, newAuth),
  );
  assert.deepEqual(verifiedOld, {
    shipmentId: OLD_TRANSPORT, proofDigest: permitOld.proofDigest, verifiedLegs: 2,
  });
  assert.deepEqual(verifiedNew, {
    shipmentId: NEW_TRANSPORT, proofDigest: permitNew.proofDigest, verifiedLegs: 2,
  });

  // --- 9. Final per-transport seals, witnesses and release state -------------
  const oldFinal = await get('/v1/shipments/' + OLD_TRANSPORT, oldAuth, 200);
  const newFinal = await get('/v1/shipments/' + NEW_TRANSPORT, newAuth, 200);
  assert.equal(oldFinal.body.operationalState, 'released');
  assert.equal(newFinal.body.operationalState, 'released');
  assert.equal(oldFinal.body.releasedPermitId, permitOld.id);
  assert.equal(newFinal.body.releasedPermitId, permitNew.id);
  assert.deepEqual(oldFinal.body.legs.map((leg) => leg.evidence.sampleCount), [4, 3]);
  assert.deepEqual(newFinal.body.legs.map((leg) => leg.evidence.sampleCount), [3, 3]);
  assert.deepEqual(oldFinal.body.legs.map((leg) => leg.review.decision), ['approve', 'approve']);
  assert.deepEqual(newFinal.body.legs.map((leg) => leg.review.decision), ['approve', 'approve']);

  const oldAudit = await get('/v1/shipments/' + OLD_TRANSPORT + '/audit?limit=100', oldAuth, 200);
  const newAudit = await get('/v1/shipments/' + NEW_TRANSPORT + '/audit?limit=100', newAuth, 200);
  const oldEvents = oldAudit.body.entries.map((entry) => entry.event);
  const newEvents = newAudit.body.entries.map((entry) => entry.event);
  for (const event of ['attribution_pending', 'attribution_resolved', 'review_recorded',
    'permit_issued', 'permit_redeemed']) {
    assert.ok(oldEvents.includes(event), 'OLD audit missing ' + event);
  }
  for (const event of ['review_recorded', 'permit_issued', 'permit_redeemed']) {
    assert.ok(newEvents.includes(event), 'NEW audit missing ' + event);
  }
  // The new transport's audit also records that the overlapping item was claimed
  // by the old transport (cross-transport visibility), never admitted to NEW.
  const crossResolved = newAudit.body.entries.find(
    (entry) => entry.event === 'attribution_resolved' &&
      entry.facts.digest === pendingDigest && entry.facts.resolvedTransport === OLD_TRANSPORT,
  );
  assert.ok(crossResolved, 'NEW audit should show the cross-transport attribution outcome');
  assert.equal(newFinal.body.legs[0].evidence.sealDigest, statementDigest(newWest.seal.statement));
  assert.equal(newFinal.body.legs[1].evidence.sealDigest, statementDigest(newEast.seal.statement));
  assert.equal(oldFinal.body.legs[0].evidence.sealDigest, statementDigest(oldWest.seal.statement));
  assert.equal(oldFinal.body.legs[1].evidence.sealDigest, statementDigest(oldEast.seal.statement));

  function transportReport(statusBody, witnesses) {
    return {
      transportId: statusBody.transportId,
      waybillId: statusBody.waybillId,
      registeredBy: witnesses.registrar,
      state: statusBody.operationalState,
      releasedPermitId: statusBody.releasedPermitId,
      proofDigest: statusBody.latestPermit?.proofDigest ?? null,
      legs: statusBody.legs.map((leg) => ({
        legId: leg.legId,
        sealDigest: leg.evidence.sealDigest,
        sampleCount: leg.evidence.sampleCount,
        manifestMatches: leg.evidence.manifestMatches,
        witness: leg.review && {
          operator: leg.review.operator,
          site: leg.review.site,
          decision: leg.review.decision,
          recordedAt: leg.review.recordedAt,
        },
      })),
    };
  }
  report.transports = [
    transportReport(oldFinal.body, { registrar: 'clerk-old（业务员甲）' }),
    transportReport(newFinal.body, { registrar: 'clerk-new（业务员乙）' }),
  ];
  report.attribution = {
    digest: pendingDigest,
    requestId: attribution.requestId,
    resolvedTo: OLD_TRANSPORT,
    operator: resolved.body.attribution.operator,
    intakeDisposition: resolved.body.attribution.intake.disposition,
    originalSignaturePreserved: admitted.body.signature === oldWest.ambiguous.signature,
  };
  report.ambiguousExternalCall = {
    method: 'GET', path: '/v1/shipments/' + REUSE_WAYBILL, status: 409, error: 'waybill_ambiguous',
  };
  report.legacyCredentialRedemption = {
    route: '/v1/permits/' + permitOld.id + '/redeem',
    status: redeemOld.status,
    permitStatus: redeemOld.body.permit.status,
  };
  report.offlineVerified = {
    [OLD_TRANSPORT]: verifiedOld.verifiedLegs,
    [NEW_TRANSPORT]: verifiedNew.verifiedLegs,
  };

  console.log(JSON.stringify(report, null, 2));
} finally {
  if (server?.listening) await closeServer(server);
  gateway?.close();
  await rm(folder, { recursive: true, force: true });
}

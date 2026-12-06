import { generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import {
  manifestDigest, PROTOCOL, TRANSPORT_PROTOCOL, signingBytes, statementDigest,
} from '../src/wire/envelope.js';
import { sha256 } from '../src/wire/fields.js';

// Synthetic two-transport scenario: the carrier reuses one external waybill
// number on two consecutive shifts, and the same two probes serve both routes
// (including an overlapping registration window at shift handover).
export const REUSE_EPOCH = 1_790_000_000_000;
export const REUSE_WAYBILL = 'WB-REUSE-001';
export const OLD_TRANSPORT = 'T-WBREUSE-DAY1';
export const NEW_TRANSPORT = 'T-WBREUSE-DAY2';
export const DEMO_CLOCK = REUSE_EPOCH + 500_000;

const POLICY = {
  minTemperatureMilliC: 12_000,
  maxTemperatureMilliC: 14_000,
  minHumidityMilliPct: 60_000,
  maxHumidityMilliPct: 95_000,
  maxGapMs: 120_000,
};

export function syntheticReuseRoute() {
  const keys = new Map([
    ['probe-a', generateKeyPairSync('ed25519')],
    ['probe-b', generateKeyPairSync('ed25519')],
  ]);
  const operators = [
    { id: 'clerk-old', site: 'depot', capabilities: ['issue', 'inspect', 'attribute'], registrar: '业务员甲（第一天班）' },
    { id: 'clerk-new', site: 'depot', capabilities: ['issue', 'inspect', 'attribute'], registrar: '业务员乙（第二天班）' },
    { id: 'hub-desk', site: 'hub', capabilities: ['witness', 'inspect'] },
    { id: 'market-desk', site: 'market', capabilities: ['witness', 'redeem', 'inspect'] },
    { id: 'depot-reader', site: 'depot', capabilities: ['inspect'] },
  ];
  const auth = Object.fromEntries(operators.map(({ id }) => [id, 'Bearer ' + randomBytes(24).toString('base64url')]));

  const day1 = REUSE_EPOCH;
  const config = {
    version: 1,
    futureSkewMs: 60_000,
    maxPermitTtlMs: 600_000,
    sites: ['depot', 'hub', 'market'],
    devices: [...keys].map(([id, { publicKey }]) => ({
      id,
      publicKey: publicKey.export({ format: 'der', type: 'spki' }).toString('base64url'),
    })),
    operators: operators.map(({ id, site, capabilities }) => ({
      id, site, capabilities, tokenHash: sha256(auth[id].slice(7)),
    })),
    shipments: [
      {
        // First clerk registered yesterday's transport under the reused number.
        id: REUSE_WAYBILL,
        transportId: OLD_TRANSPORT,
        policy: POLICY,
        legs: [
          { id: 'west', deviceId: 'probe-a', from: 'depot', to: 'hub',
            startsAt: day1, endsAt: day1 + 180_000 },
          { id: 'east', deviceId: 'probe-b', from: 'hub', to: 'market',
            startsAt: day1 + 180_000, endsAt: day1 + 360_000 },
        ],
      },
      {
        // Second clerk registered today's transport under the same number.
        // Its west window opens early (next shift preparation) and overlaps the
        // old west window between +120s and +180s.
        id: REUSE_WAYBILL,
        transportId: NEW_TRANSPORT,
        policy: POLICY,
        legs: [
          { id: 'west', deviceId: 'probe-a', from: 'depot', to: 'hub',
            startsAt: day1 + 120_000, endsAt: day1 + 300_000 },
          { id: 'east', deviceId: 'probe-b', from: 'hub', to: 'market',
            startsAt: day1 + 300_000, endsAt: day1 + 480_000 },
        ],
      },
    ],
  };

  function signBytes(deviceId, bytes) {
    return sign(null, bytes, keys.get(deviceId).privateKey).toString('base64url');
  }

  function signed(statement, signer = statement.deviceId) {
    return { statement, signature: signBytes(signer, signingBytes(statement)) };
  }

  function sample(transport, leg, seq, offset, options = {}) {
    const upgraded = options.upgraded === true;
    const statement = {
      protocol: upgraded ? TRANSPORT_PROTOCOL : PROTOCOL,
      shipmentId: REUSE_WAYBILL,
      ...(upgraded ? { transportId: transport.transportId } : {}),
      legId: leg.id,
      deviceId: options.deviceId ?? leg.deviceId,
      capturedAt: leg.startsAt + offset,
      kind: 'sample',
      payload: {
        seq,
        temperatureMilliC: options.temperature ?? 13_000,
        humidityMilliPct: options.humidity ?? 80_000,
      },
    };
    return signed(statement, options.signer ?? statement.deviceId);
  }

  function seal(transport, leg, samples, options = {}) {
    const upgraded = options.upgraded === true;
    const statement = {
      protocol: upgraded ? TRANSPORT_PROTOCOL : PROTOCOL,
      shipmentId: REUSE_WAYBILL,
      ...(upgraded ? { transportId: transport.transportId } : {}),
      legId: leg.id,
      deviceId: leg.deviceId,
      capturedAt: options.capturedAt ?? leg.endsAt,
      kind: 'seal',
      payload: {
        sampleCount: options.sampleCount ?? samples.length,
        manifest: options.manifest ?? manifestDigest(
          samples.map(({ statement: sampleStatement }) => statementDigest(sampleStatement))),
      },
    };
    return signed(statement);
  }

  // Old firmware (v1, no transport identity): T1 west has four samples; the
  // seq-3 capture at +150s lies inside both west windows and is the one ambiguous
  // backfill. The seal commits all four digests.
  function oldWestStory(oldTransport, westLeg) {
    const s0 = sample(oldTransport, westLeg, 0, 10_000);
    const s1 = sample(oldTransport, westLeg, 1, 60_000);
    const s2 = sample(oldTransport, westLeg, 2, 110_000);
    const ambiguous = sample(oldTransport, westLeg, 3, 150_000);
    const sealMessage = seal(oldTransport, westLeg, [s0, s1, s2, ambiguous]);
    return { samples: [s0, s1, s2, ambiguous], ambiguous, seal: sealMessage };
  }

  function oldEastStory(oldTransport, eastLeg) {
    const samples = [
      sample(oldTransport, eastLeg, 0, 20_000),
      sample(oldTransport, eastLeg, 1, 70_000),
      sample(oldTransport, eastLeg, 2, 110_000),
    ];
    return { samples, seal: seal(oldTransport, eastLeg, samples) };
  }

  // Upgraded probes (v2) sign the new transport identity explicitly.
  function newWestStory(newTransport, westLeg) {
    const samples = [
      sample(newTransport, westLeg, 0, 30_000, { upgraded: true }),
      sample(newTransport, westLeg, 1, 90_000, { upgraded: true }),
      sample(newTransport, westLeg, 2, 150_000, { upgraded: true }),
    ];
    return { samples, seal: seal(newTransport, westLeg, samples, { upgraded: true }) };
  }

  function newEastStory(newTransport, eastLeg) {
    const samples = [
      sample(newTransport, eastLeg, 0, 30_000, { upgraded: true }),
      sample(newTransport, eastLeg, 1, 90_000, { upgraded: true }),
      sample(newTransport, eastLeg, 2, 150_000, { upgraded: true }),
    ];
    return { samples, seal: seal(newTransport, eastLeg, samples, { upgraded: true }) };
  }

  const oldTransport = config.shipments[0];
  const newTransport = config.shipments[1];
  const [oldWest, oldEast] = oldTransport.legs;
  const [newWest, newEast] = newTransport.legs;

  return {
    config, auth, operators, keys,
    oldTransport, newTransport,
    oldWest, oldEast, newWest, newEast,
    sample, seal, signed, signBytes,
    oldWestStory, oldEastStory, newWestStory, newEastStory,
  };
}

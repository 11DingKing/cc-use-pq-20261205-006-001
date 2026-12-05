import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { collect } from '../lib/sealed/recipient.js';
import { id, NOW, OUTBOX, workbench } from './yard.js';

const PAGE = { after: Number.MAX_SAFE_INTEGER, limit: 50 };

function caseDesk(y, { mode = 'case' } = {}) {
  return y.relay.admin.create({
    route: 'case-desk', sender: 'lab', recipient: 'board', purpose: 'review',
    sealingKey: y.key.publicKey, maxLifetimeMs: 90_000, enabled: true, collectionMode: mode,
  });
}

function handlers(y) {
  const ana = y.relay.admin.registerHandler({ handler: 'ana', institution: 'east-hospital' });
  const bo = y.relay.admin.registerHandler({ handler: 'bo', institution: 'east-hospital' });
  return { ana, bo };
}

test('one workstation certificate serves two handlers whose case lists stay disjoint', async (t) => {
  const y = workbench(t, { extended: true });
  const station = y.fingerprint.receiver;
  const desk = caseDesk(y);
  const { ana, bo } = handlers(y);
  const d1 = y.deposit(y.capsule({ route: desk }));
  const d2 = y.deposit(y.capsule({ route: desk }));
  const d3 = y.deposit(y.capsule({ route: desk }));
  const g1 = y.relay.admin.assignCase({ delivery: d1.delivery, handler: 'ana', workstation: station });
  const g2 = y.relay.admin.assignCase({ delivery: d2.delivery, handler: 'bo', workstation: station });
  const g3 = y.relay.admin.assignCase({ delivery: d3.delivery, handler: 'ana', workstation: station });
  assert.ok(g1.grant && g2.grant && g3.grant);

  assert.deepEqual(y.relay.mailbox(station, PAGE, ana.handlerToken).items.map((d) => d.delivery),
    [d3.delivery, d1.delivery]);
  assert.deepEqual(y.relay.mailbox(station, PAGE, bo.handlerToken).items.map((d) => d.delivery),
    [d2.delivery]);
  // The certificate-only station view still sees the whole channel (endpoint scope).
  const stationView = y.relay.mailbox(station, PAGE).items.map((d) => d.delivery).sort((a, b) => a - b);
  assert.deepEqual(stationView, [d1.delivery, d2.delivery, d3.delivery].map((d) => d).sort((a, b) => a - b));

  assert.throws(() => y.relay.claim(station, d1.delivery, { claim: id() }), { code: 'grant_required' });
  assert.throws(() => y.relay.claim(station, d2.delivery, { claim: id(), grant: g1.grant }),
    { code: 'grant_missing' });
  // A different enrolled certificate (second cert of the same station operator) cannot
  // present a grant that is bound to the shared workstation fingerprint.
  assert.throws(() => y.relay.claim(y.fingerprint.backup, d1.delivery, { claim: id(), grant: g1.grant }),
    { code: 'workstation_mismatch' });
  // A grant token cannot be replayed against another delivery's ticket path.
  const lease = y.relay.claim(station, d1.delivery, { claim: id(), grant: g1.grant });
  assert.throws(() => y.relay.download(station, d2.delivery, lease.lease), { code: 'lease_missing' });

  const http = await y.network();
  const anaHttp = await http.call('receiver', 'GET', '/v1/deliveries', undefined,
    { 'X-Handler-Token': ana.handlerToken });
  assert.equal(anaHttp.status, 200);
  assert.deepEqual(anaHttp.value.items.map((d) => d.delivery), [d3.delivery, d1.delivery]);
  const boHttp = await http.call('receiver', 'GET', '/v1/deliveries', undefined,
    { 'X-Handler-Token': bo.handlerToken });
  assert.deepEqual(boHttp.value.items.map((d) => d.delivery), [d2.delivery]);
  const badToken = await http.call('receiver', 'GET', '/v1/deliveries', undefined,
    { 'X-Handler-Token': 'a'.repeat(32) });
  assert.equal(badToken.status, 403);
  assert.equal(badToken.value.error, 'handler_unknown');
  // The sender-side certificate belongs to another institution and cannot use a
  // recipient handler token to narrow (or widen) its mailbox.
  const crossInstitution = await http.call('sender', 'GET', '/v1/deliveries', undefined,
    { 'X-Handler-Token': ana.handlerToken });
  assert.equal(crossInstitution.status, 403);
  assert.equal(crossInstitution.value.error, 'handler_mismatch');
  assert.deepEqual(y.errors, []);
});

test('grant revocation kills an unexpired ticket and the replacement handler continues', (t) => {
  const y = workbench(t, { extended: true });
  const station = y.fingerprint.receiver;
  const desk = caseDesk(y);
  const { ana, bo } = handlers(y);
  const d = y.deposit(y.capsule({ route: desk }));
  const gA = y.relay.admin.assignCase({ delivery: d.delivery, handler: 'ana', workstation: station });
  const ticketA = id();
  const leaseA = y.relay.claim(station, d.delivery, { claim: ticketA, grant: gA.grant });
  assert.equal(leaseA.operator, 'ana');
  assert.equal(leaseA.grant, gA.grant);
  y.relay.download(station, d.delivery, ticketA);

  const revoked = y.relay.admin.revokeGrant({ grant: gA.grant });
  assert.equal(revoked.status, 'revoked');
  assert.throws(() => y.relay.download(station, d.delivery, ticketA), { code: 'grant_revoked' });
  assert.throws(() => y.relay.acknowledge(station, d.delivery, {
    lease: ticketA, outcome: 'accepted', envelopeDigest: d.envelopeDigest,
  }), { code: 'grant_revoked' });
  assert.deepEqual(y.relay.mailbox(station, PAGE, ana.handlerToken).items, []);

  const gB = y.relay.admin.assignCase({ delivery: d.delivery, handler: 'bo', workstation: station });
  const ticketB = id();
  const leaseB = y.relay.claim(station, d.delivery, { claim: ticketB, grant: gB.grant });
  assert.equal(leaseB.operator, 'bo');
  const download = y.relay.download(station, d.delivery, ticketB);
  assert.equal(download.envelopeDigest, d.envelopeDigest);
  const receipt = y.relay.acknowledge(station, d.delivery, {
    lease: ticketB, outcome: 'accepted', envelopeDigest: d.envelopeDigest,
  });
  assert.equal(receipt.result, 'accepted');
  assert.equal(y.relay.inspect(y.fingerprint.sender, d.delivery).status, 'acknowledged');

  const report = y.relay.admin.reconcile(d.delivery);
  assert.equal(report.consistent, true, JSON.stringify(report.problems));
  assert.equal(report.leaseCount, 2);
  assert.equal(report.grantCount, 2);
  const events = y.relay.history(y.fingerprint.sender, d.delivery, { after: 0, limit: 50 }).items;
  assert.deepEqual(events.filter((e) => e.action === 'claimed').map((e) => e.actor), ['ana', 'bo']);
  assert.deepEqual(events.filter((e) => e.action === 'receipt-recorded').map((e) => e.actor), ['bo']);
});

test('handover keeps the original evidence and attributes the continuation to the substitute', async (t) => {
  const y = workbench(t, { extended: true });
  const http = await y.network();
  const station = y.fingerprint.receiver;
  const desk = caseDesk(y);
  const { ana, bo } = handlers(y);
  const d = y.deposit(y.capsule({ route: desk }));
  const gA = y.relay.admin.assignCase({ delivery: d.delivery, handler: 'ana', workstation: station });
  const ticketA = id();
  y.relay.claim(station, d.delivery, { claim: ticketA, grant: gA.grant });
  // The original handler has downloaded (and locally persisted) the capsule but the
  // receipt has not reached the relay.
  y.relay.download(station, d.delivery, ticketA);

  const handover = y.relay.admin.handoverCase({
    delivery: d.delivery, from: 'ana', to: 'bo', reason: 'shift-handover',
  });
  assert.equal(handover.from.status, 'transferred');
  assert.equal(handover.to.status, 'active');
  assert.equal(handover.from.replacement, handover.to.grant);
  assert.throws(() => y.relay.download(station, d.delivery, ticketA), { code: 'grant_revoked' });
  assert.throws(() => y.relay.acknowledge(station, d.delivery, {
    lease: ticketA, outcome: 'accepted', envelopeDigest: d.envelopeDigest,
  }), { code: 'grant_revoked' });
  assert.deepEqual(y.relay.mailbox(station, PAGE, ana.handlerToken).items.map((x) => x.delivery), []);
  assert.deepEqual(y.relay.mailbox(station, PAGE, bo.handlerToken).items.map((x) => x.delivery),
    [d.delivery]);

  const ticketB = id();
  y.relay.claim(station, d.delivery, { claim: ticketB, grant: handover.to.grant });
  y.relay.download(station, d.delivery, ticketB);
  y.relay.acknowledge(station, d.delivery, {
    lease: ticketB, outcome: 'accepted', envelopeDigest: d.envelopeDigest,
  });

  const evidence = await http.call('receiver', 'GET', `/v1/deliveries/${d.delivery}/assignments`);
  assert.equal(evidence.status, 200);
  assert.equal(evidence.value.mode, 'case');
  assert.deepEqual(evidence.value.grants.map((g) => [g.handler, g.status]),
    [['ana', 'transferred'], ['bo', 'active']]);
  assert.deepEqual(evidence.value.leases.map((l) => [l.operator, l.finishedAt !== null, l.result]),
    [['ana', false, null], ['bo', true, 'accepted']]);

  const events = y.relay.history(y.fingerprint.sender, d.delivery, { after: 0, limit: 50 }).items;
  assert.deepEqual(events.map((e) => e.action), [
    'deposited', 'case-assigned', 'claimed', 'download-authorized',
    'case-assigned', 'case-handed-over', 'claimed', 'download-authorized', 'receipt-recorded',
  ]);
  assert.equal(y.relay.admin.reconcile(d.delivery).consistent, true);
  assert.throws(() => y.relay.admin.handoverCase({ delivery: d.delivery, from: 'ana', to: 'bo' }),
    { code: 'grant_missing' });
});

test('collect with grants uses separate journals and output files for two handlers on one cert', async (t) => {
  const y = workbench(t, { extended: true });
  const http = await y.network();
  const stationCert = y.certs.receiver;
  const desk = caseDesk(y);
  handlers(y);
  const anaPayload = Buffer.from('synthetic case one for handler ana');
  const boPayload = Buffer.from('synthetic case two for handler bo');
  const d1 = y.deposit(y.capsule({ route: desk, bytes: anaPayload }));
  const d2 = y.deposit(y.capsule({ route: desk, bytes: boPayload }));
  const g1 = y.relay.admin.assignCase({ delivery: d1.delivery, handler: 'ana', workstation: y.fingerprint.receiver });
  const g2 = y.relay.admin.assignCase({ delivery: d2.delivery, handler: 'bo', workstation: y.fingerprint.receiver });

  const anaDir = join(y.root, 'ana-files');
  const boDir = join(y.root, 'bo-files');
  mkdirSync(anaDir, { recursive: true });
  mkdirSync(boDir, { recursive: true });
  const anaJournal = join(y.root, 'ana-journal.sqlite');
  const boJournal = join(y.root, 'bo-journal.sqlite');
  const anaOut = join(anaDir, 'case-one.bin');
  const boOut = join(boDir, 'case-two.bin');
  const anaConfig = {
    address: http.address, tls: stationCert, openKey: y.key.privateKey,
    journal: anaJournal, out: anaOut, grant: g1.grant, delivery: d1.delivery,
  };
  const boConfig = {
    address: http.address, tls: stationCert, openKey: y.key.privateKey,
    journal: boJournal, out: boOut, grant: g2.grant, delivery: d2.delivery,
  };

  const anaResult = await collect(anaConfig);
  assert.equal(anaResult.receipt.result, 'accepted');
  assert.deepEqual(readFileSync(anaOut), anaPayload);
  const boResult = await collect(boConfig);
  assert.equal(boResult.receipt.result, 'accepted');
  assert.deepEqual(readFileSync(boOut), boPayload);

  // Retries replay the same receipt from each handler's own journal.
  assert.deepEqual((await collect(anaConfig)).receipt, anaResult.receipt);
  assert.deepEqual((await collect(boConfig)).receipt, boResult.receipt);

  const anaDb = new DatabaseSync(anaJournal);
  try {
    const rows = anaDb.prepare('SELECT handler, output, delivery FROM collections').all();
    assert.equal(rows.length, 1);
    assert.equal(rows[0].handler, g1.grant);
    assert.equal(rows[0].delivery, d1.delivery);
    assert.equal(rows[0].output, resolve(anaOut));
  } finally {
    anaDb.close();
  }
  const boDb = new DatabaseSync(boJournal);
  try {
    const rows = boDb.prepare('SELECT handler, output, delivery FROM collections').all();
    assert.equal(rows.length, 1);
    assert.equal(rows[0].handler, g2.grant);
    assert.equal(rows[0].output, resolve(boOut));
  } finally {
    boDb.close();
  }

  // Ana's grant cannot drive a fresh case assigned to Bo even through the
  // resilient collector: the grant is bound to Ana's own delivery.
  const d3 = y.deposit(y.capsule({ route: desk, bytes: Buffer.from('third case') }));
  y.relay.admin.assignCase({ delivery: d3.delivery, handler: 'bo', workstation: y.fingerprint.receiver });
  const cross = { ...anaConfig, delivery: d3.delivery, out: join(anaDir, 'cross.bin') };
  await assert.rejects(collect(cross), { code: 'grant_missing' });
  assert.equal(readFileSync(anaOut).equals(anaPayload), true);
  assert.equal(existsSync(join(anaDir, 'cross.bin')), false);
});

test('the ordinary channel remains the explicit default and still works without grants', (t) => {
  const y = workbench(t);
  assert.equal(y.route.collectionMode ?? 'channel', 'channel');
  const d = y.deposit(y.capsule());
  const lease = y.relay.claim(y.fingerprint.receiver, d.delivery, { claim: id() });
  assert.equal(lease.grant, null);
  assert.equal(lease.operator, 'board');
  y.relay.download(y.fingerprint.receiver, d.delivery, lease.lease);
  const receipt = y.relay.acknowledge(y.fingerprint.receiver, d.delivery, {
    lease: lease.lease, outcome: 'accepted', envelopeDigest: d.envelopeDigest,
  });
  assert.equal(receipt.result, 'accepted');
  assert.throws(() => y.relay.admin.create({
    route: 'mode-bad', sender: 'lab', recipient: 'board', purpose: 'review',
    sealingKey: y.key.publicKey, maxLifetimeMs: 90_000, enabled: true, collectionMode: 'pager',
  }), { code: 'invalid_choice' });
  // Handler enrolment conflicts across institutions.
  y.relay.admin.registerHandler({ handler: 'ana', institution: 'east-hospital' });
  assert.throws(() => y.relay.admin.registerHandler({ handler: 'ana', institution: 'west-hospital' }),
    { code: 'operator_conflict' });
});

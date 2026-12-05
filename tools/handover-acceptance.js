// End-to-end acceptance for per-case handler authorization and shift handover.
//
// Scenario (see README "个案收件授权与交班"):
//   * one registered receiving workstation certificate is shared by two synthetic
//     handlers, ana and bo;
//   * three reports are dispatched case-by-case (ana gets cases 1 and 3, bo case 2);
//   * ana collects case 1 and bo collects case 2 with the real `collect` CLI;
//   * case 3 is claimed and downloaded by ana and its plaintext is verified and
//     persisted locally with the `call` + `open` tools, but the receipt never reaches
//     the relay;
//   * the duty officer hands case 3 from ana to bo; ana's unexpired ticket is then
//     rejected by the relay and ana's retry fails;
//   * bo completes case 3 with a fresh grant and the resilient collector retries;
//   * handler case lists, evidence attribution, journals and local files are checked
//     to be strictly separated.

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import {
  existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { exchange } from '../lib/channel/client.js';
import { certificateFingerprint } from '../lib/control/trust.js';
import { seal } from '../lib/sealed/capsule.js';
import { localCertificates } from './local-certificates.js';

const repoRoot = join(import.meta.dirname, '..');
const relayBin = join(repoRoot, 'bin', 'relay.js');
const root = mkdtempSync(join(tmpdir(), 'clinic-relay-handover-'));
const db = join(root, 'relay.sqlite');
const certs = localCertificates(root, { extended: true });
const stationPaths = certs.station.paths;
const stationFingerprint = certificateFingerprint(certs.station.cert);
const openingPair = generateKeyPairSync('x25519');
const openingKey = join(root, 'opening.key');
writeFileSync(openingKey, openingPair.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
const operation = () => randomBytes(16).toString('hex');
const sha256 = (buffer) => createHash('sha256').update(buffer).digest('hex');

const reports = {
  d1: Buffer.from('HANDOVER CASE 1 — ana fully collects and confirms this report.'),
  d2: Buffer.from('HANDOVER CASE 2 — bo fully collects and confirms this report.'),
  d3: Buffer.from('HANDOVER CASE 3 — ana saves it before handover; bo finishes it after shift.'),
};
const reportHash = Object.fromEntries(Object.entries(reports).map(([key, value]) => [key, sha256(value)]));

let server;
let address;
let failed = false;

function runCli(args) {
  return new Promise((resolve) => {
    const cli = spawn(process.execPath, [relayBin, ...args], {
      cwd: repoRoot, stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    cli.stdout.on('data', (chunk) => { stdout += chunk; });
    cli.stderr.on('data', (chunk) => { stderr += chunk; });
    cli.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

async function admin(verb, document) {
  const input = join(root, `admin-${verb}-${operation()}.json`);
  writeFileSync(input, JSON.stringify(document));
  const result = await runCli(['admin', verb, '--database', db, '--input', input]);
  assert.equal(result.code, 0, `admin ${verb} failed: ${result.stderr}\n${result.stdout}`);
  return JSON.parse(result.stdout);
}

async function startServer() {
  server = spawn(process.execPath, [relayBin, 'serve', '--database', db, '--port', '0',
    '--cert', certs.server.paths.cert, '--key', certs.server.paths.key, '--ca', certs.server.paths.ca],
  { cwd: repoRoot, stdio: ['ignore', 'pipe', 'inherit'] });
  address = await new Promise((resolve, reject) => {
    let text = '';
    const timeout = setTimeout(() => reject(new Error('Handover relay did not start in 5s')), 5000);
    server.once('error', reject);
    server.once('exit', (code) => {
      clearTimeout(timeout);
      reject(new Error(`Relay stopped during startup (${code})`));
    });
    server.stdout.on('data', (chunk) => {
      text += chunk;
      const endpoint = /"address": "(https:\/\/127\.0\.0\.1:[0-9]+)"/.exec(text)?.[1];
      if (endpoint) {
        clearTimeout(timeout);
        resolve(endpoint);
      }
    });
  });
}

async function stopServer() {
  if (!server || server.exitCode !== null || server.signalCode !== null) {
    return;
  }
  const exited = once(server, 'exit');
  server.kill('SIGTERM');
  const [code, signal] = await exited;
  assert.equal(signal, null);
  assert.equal(code, 0);
}

async function api(peer, method, path, body, expected = 200, headers) {
  const outcome = await exchange(address, certs[peer], method, '/v1' + path, body, headers);
  assert.equal(outcome.status, expected, `${method} ${path}: ${JSON.stringify(outcome.value)}`);
  return outcome.value;
}

async function cliJson(args) {
  const result = await runCli(args);
  assert.equal(result.code, 0, `CLI ${args.join(' ')} failed: ${result.stderr}\n${result.stdout}`);
  return JSON.parse(result.stdout);
}

async function collectAs(handler, delivery, grant, outFile, journal) {
  mkdirSync(dirname(outFile), { recursive: true });
  return cliJson(['collect', '--address', address,
    '--cert', stationPaths.cert, '--key', stationPaths.key, '--ca', stationPaths.ca,
    '--opening-key', openingKey, '--journal', journal, '--delivery', String(delivery),
    '--out', outFile, '--grant', grant]);
}

function listFiles(directory) {
  if (!existsSync(directory)) {
    return [];
  }
  return readdirSync(directory, { withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => join(directory, entry.name));
}

try {
  // --- Registry: one sender, ONE shared workstation certificate, two handlers. ---
  await admin('enrol', {
    operator: 'lab', institution: 'central-lab', role: 'sender',
    fingerprint: certificateFingerprint(certs.sender.cert),
  });
  await admin('enrol', {
    operator: 'station', institution: 'review-center', role: 'recipient',
    fingerprint: stationFingerprint,
  });
  const ana = await admin('handler', { handler: 'ana', institution: 'review-center' });
  const bo = await admin('handler', { handler: 'bo', institution: 'review-center' });
  assert.match(ana.handlerToken, /^[0-9a-f]{32}$/);
  assert.match(bo.handlerToken, /^[0-9a-f]{32}$/);
  assert.notEqual(ana.handlerToken, bo.handlerToken);

  const route = await admin('create', {
    route: 'case-desk', sender: 'lab', recipient: 'station', purpose: 'review',
    sealingKey: openingPair.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    maxLifetimeMs: 120_000, enabled: true, collectionMode: 'case',
  });
  assert.equal(route.collectionMode, 'case');

  await startServer();

  // --- Sender deposits three distinct cases. ---
  const offered = {};
  for (const key of ['d1', 'd2', 'd3']) {
    const capsule = seal(reports[key], route, { request: operation(), expires: Date.now() + 90_000 });
    const submission = await api('sender', 'POST', '/deliveries', capsule, 201);
    offered[key] = { delivery: submission.delivery, digest: submission.envelopeDigest };
  }
  const [d1, d2, d3] = [offered.d1.delivery, offered.d2.delivery, offered.d3.delivery];

  // --- Duty officer dispatches per case (派案). ---
  const g1 = (await admin('assign', { delivery: d1, handler: 'ana', workstation: stationFingerprint })).grant;
  const g2 = (await admin('assign', { delivery: d2, handler: 'bo', workstation: stationFingerprint })).grant;
  const g3 = (await admin('assign', { delivery: d3, handler: 'ana', workstation: stationFingerprint })).grant;

  // --- Handler case lists are disjoint despite the identical TLS certificate. ---
  const anaList = await api('station', 'GET', '/deliveries', undefined, 200,
    { 'X-Handler-Token': ana.handlerToken });
  assert.deepEqual(anaList.items.map((item) => item.delivery), [d3, d1]);
  const boList = await api('station', 'GET', '/deliveries', undefined, 200,
    { 'X-Handler-Token': bo.handlerToken });
  assert.deepEqual(boList.items.map((item) => item.delivery), [d2]);

  // The same narrowing through the shipped `call` CLI flag.
  const anaCliList = await cliJson(['call', '--address', address,
    '--cert', stationPaths.cert, '--key', stationPaths.key, '--ca', stationPaths.ca,
    '--path', '/v1/deliveries', '--handler-token', ana.handlerToken]);
  assert.deepEqual(anaCliList.items.map((item) => item.delivery), [d3, d1]);

  const anaDir = join(root, 'ana-files');
  const boDir = join(root, 'bo-files');
  const anaJournal = join(root, 'ana-journal.sqlite');
  const boJournal = join(root, 'bo-journal.sqlite');

  // --- Ana completes case 1; Bo completes case 2, each with their own journal/files. ---
  const anaReceipt = await collectAs('ana', d1, g1, join(anaDir, 'case1.bin'), anaJournal);
  assert.equal(anaReceipt.receipt.result, 'accepted');
  assert.equal(readFileSync(join(anaDir, 'case1.bin')).equals(reports.d1), true);
  assert.equal(statSync(join(anaDir, 'case1.bin')).mode & 0o777, 0o600);

  const boReceipt = await collectAs('bo', d2, g2, join(boDir, 'case2.bin'), boJournal);
  assert.equal(boReceipt.receipt.result, 'accepted');
  assert.equal(readFileSync(join(boDir, 'case2.bin')).equals(reports.d2), true);
  assert.equal(statSync(join(boDir, 'case2.bin')).mode & 0o777, 0o600);

  // Retries replay the stored receipt from each handler's own journal.
  const anaRetry = await collectAs('ana', d1, g1, join(anaDir, 'case1.bin'), anaJournal);
  assert.deepEqual(anaRetry.receipt, anaReceipt.receipt);
  const boRetry = await collectAs('bo', d2, g2, join(boDir, 'case2.bin'), boJournal);
  assert.deepEqual(boRetry.receipt, boReceipt.receipt);

  // --- Case 3: Ana claims and downloads; the file is verified and persisted, but
  //     the receipt never reaches the relay (the handover precondition). ---
  const anaClaim = operation();
  const claim3 = await api('station', 'POST', `/deliveries/${d3}/claim`,
    { claim: anaClaim, grant: g3 }, 200);
  assert.equal(claim3.operator, 'ana');
  assert.equal(claim3.grant, g3);
  const download3 = join(anaDir, 'case3-download.json');
  const callDownload = await runCli(['call', '--address', address,
    '--cert', stationPaths.cert, '--key', stationPaths.key, '--ca', stationPaths.ca,
    '--path', `/v1/deliveries/${d3}/content?lease=${anaClaim}`, '--out', download3]);
  assert.equal(callDownload.code, 0, callDownload.stderr);
  const anaCase3File = join(anaDir, 'case3-ana.bin');
  const openResult = await cliJson(['open', '--input', download3, '--key', openingKey, '--out', anaCase3File]);
  assert.equal(openResult.delivery, d3);
  assert.equal(readFileSync(anaCase3File).equals(reports.d3), true);
  assert.equal(statSync(anaCase3File).mode & 0o777, 0o600);
  const beforeHandover = await api('station', 'GET', `/deliveries/${d3}`);
  assert.equal(beforeHandover.status, 'available');
  const historyBefore = await api('station', 'GET', `/deliveries/${d3}/history?limit=50`);
  assert.equal(historyBefore.items.some((e) => e.action === 'receipt-recorded'), false);

  // --- Duty officer decides the todo continues with Bo (交班). ---
  const handover = await admin('handover', {
    delivery: d3, from: 'ana', to: 'bo', reason: 'shift-handover',
  });
  assert.equal(handover.from.grant, g3);
  assert.equal(handover.from.status, 'transferred');
  assert.equal(handover.to.status, 'active');
  assert.equal(handover.from.replacement, handover.to.grant);
  const g3b = handover.to.grant;

  // --- Revocation/transfer neutralizes Ana's still-fresh ticket everywhere. ---
  const oldContent = await exchange(address, certs.station, 'GET',
    `/v1/deliveries/${d3}/content?lease=${anaClaim}`);
  assert.equal(oldContent.status, 403);
  assert.equal(oldContent.value.error, 'grant_revoked');
  const oldReceipt = await exchange(address, certs.station, 'POST',
    `/v1/deliveries/${d3}/receipt`,
    { lease: anaClaim, outcome: 'accepted', envelopeDigest: offered.d3.digest });
  assert.equal(oldReceipt.status, 403);
  assert.equal(oldReceipt.value.error, 'grant_revoked');
  const oldGrantClaim = await exchange(address, certs.station, 'POST',
    `/v1/deliveries/${d3}/claim`, { claim: operation(), grant: g3 });
  assert.equal(oldGrantClaim.status, 403);
  assert.equal(oldGrantClaim.value.error, 'grant_revoked');

  // Ana's own collector retry with the revoked grant must fail and write no file.
  const anaRetryJournal = join(root, 'ana-retry-journal.sqlite');
  const anaRetryOut = join(anaDir, 'case3-retry-denied.bin');
  const deniedRetry = await runCli(['collect', '--address', address,
    '--cert', stationPaths.cert, '--key', stationPaths.key, '--ca', stationPaths.ca,
    '--opening-key', openingKey, '--journal', anaRetryJournal, '--delivery', String(d3),
    '--out', anaRetryOut, '--grant', g3]);
  assert.notEqual(deniedRetry.code, 0);
  assert.match(deniedRetry.stderr, /revoked|transferred/);
  assert.equal(existsSync(anaRetryOut), false);

  // --- Lists after handover: Ana loses case 3; Bo sees cases 2 and 3. ---
  const anaAfter = await api('station', 'GET', '/deliveries', undefined, 200,
    { 'X-Handler-Token': ana.handlerToken });
  assert.deepEqual(anaAfter.items.map((item) => item.delivery), [d1]);
  const boAfter = await api('station', 'GET', '/deliveries', undefined, 200,
    { 'X-Handler-Token': bo.handlerToken });
  assert.deepEqual(boAfter.items.map((item) => item.delivery), [d3, d2]);

  // --- Bo takes over case 3 with the new grant and completes it, with retry. ---
  const boCase3 = join(boDir, 'case3.bin');
  const boTakeover = await collectAs('bo', d3, g3b, boCase3, boJournal);
  assert.equal(boTakeover.receipt.result, 'accepted');
  assert.equal(boTakeover.receipt.operator, 'bo');
  assert.equal(readFileSync(boCase3).equals(reports.d3), true);
  assert.equal(statSync(boCase3).mode & 0o777, 0o600);
  const boTakeoverRetry = await collectAs('bo', d3, g3b, boCase3, boJournal);
  assert.deepEqual(boTakeoverRetry.receipt, boTakeover.receipt);

  // --- Evidence distinguishes Ana's receipt evidence from Bo's. ---
  const evidence = await api('station', 'GET', `/deliveries/${d3}/assignments`);
  assert.deepEqual(evidence.grants.map((g) => [g.handler, g.status]),
    [['ana', 'transferred'], ['bo', 'active']]);
  assert.deepEqual(evidence.leases.map((l) => [l.operator, l.finishedAt !== null, l.result]),
    [['ana', false, null], ['bo', true, 'accepted']]);
  const history = await api('station', 'GET', `/deliveries/${d3}/history?limit=50`);
  assert.deepEqual(history.items.map((e) => e.action), [
    'deposited', 'case-assigned', 'claimed', 'download-authorized',
    'case-assigned', 'case-handed-over', 'claimed', 'download-authorized', 'receipt-recorded',
  ]);
  const attribution = history.items.filter((e) => ['claimed', 'download-authorized', 'receipt-recorded']
    .includes(e.action)).map((e) => [e.action, e.actor]);
  assert.deepEqual(attribution, [
    ['claimed', 'ana'], ['download-authorized', 'ana'],
    ['claimed', 'bo'], ['download-authorized', 'bo'], ['receipt-recorded', 'bo'],
  ]);

  // --- Reconcile every case against persistent evidence. ---
  for (const delivery of [d1, d2, d3]) {
    const report = await cliJson(['admin', 'reconcile', '--database', db, '--delivery', String(delivery)]);
    assert.equal(report.consistent, true, JSON.stringify(report.problems));
  }

  // --- Local files and journals are not mixed between handlers. ---
  const anaFiles = listFiles(anaDir);
  const boFiles = listFiles(boDir);
  const hashOf = (path) => sha256(readFileSync(path));
  const anaCase1 = join(anaDir, 'case1.bin');
  const anaCase3Saved = anaCase3File;
  const boCase2 = join(boDir, 'case2.bin');
  const boCase3Saved = boCase3;
  assert.equal(hashOf(anaCase1), reportHash.d1);
  assert.equal(hashOf(anaCase3Saved), reportHash.d3);
  assert.equal(hashOf(boCase2), reportHash.d2);
  assert.equal(hashOf(boCase3Saved), reportHash.d3);
  // The two copies of case 3 are the same plaintext but live under different
  // handler directories and carry distinct receipt attribution.
  assert.equal(hashOf(anaCase3Saved), hashOf(boCase3Saved));
  assert.notEqual(anaCase3Saved, boCase3Saved);
  // No handler directory contains the other handler's exclusive reports.
  for (const file of anaFiles) {
    assert.notEqual(hashOf(file), reportHash.d2, `ana dir contains bo's case2: ${file}`);
  }
  for (const file of boFiles) {
    assert.notEqual(hashOf(file), reportHash.d1, `bo dir contains ana's case1: ${file}`);
  }

  const journalRows = (journal) => {
    const database = new DatabaseSync(journal);
    try {
      return database.prepare('SELECT handler, delivery, output FROM collections ORDER BY delivery').all();
    } finally {
      database.close();
    }
  };
  const anaRows = journalRows(anaJournal);
  assert.deepEqual(anaRows.map((row) => [row.handler, row.delivery]), [[g1, d1]]);
  assert.ok(anaRows[0].output === resolve(anaCase1));
  const boRows = journalRows(boJournal);
  assert.deepEqual(boRows.map((row) => [row.handler, row.delivery]).sort((a, b) => a.delivery - b.delivery),
    [[g2, d2], [g3b, d3]]);
  assert.ok(boRows.some((row) => row.output === resolve(boCase2)));
  assert.ok(boRows.some((row) => row.output === resolve(boCase3Saved)));

  console.log(JSON.stringify({
    scenario: 'two-handler-shared-workstation-handover',
    address,
    cases: { d1, d2, d3 },
    handlers: { ana: ana.handler, bo: bo.handler, workstationFingerprint: stationFingerprint },
    listsBeforeHandover: { ana: [d3, d1], bo: [d2] },
    listsAfterHandover: { ana: [d1], bo: [d3, d2] },
    handover: { fromGrant: g3, toGrant: g3b, originalTicketDenied: 'grant_revoked' },
    evidenceD3: evidence.leases.map((l) => ({ operator: l.operator, finished: l.finishedAt !== null, result: l.result })),
    localFiles: { ana: anaFiles.map((f) => f.replace(root, '<root>')), bo: boFiles.map((f) => f.replace(root, '<root>')) },
    journals: { anaRows, boRows },
    reconciled: [d1, d2, d3],
    checksPassed: true,
  }, null, 2));
} catch (error) {
  failed = true;
  console.error(error);
  process.exitCode = 1;
} finally {
  await stopServer();
  if (failed) {
    console.error(`Handover acceptance failed; temporary directory retained: ${root}`);
  } else {
    rmSync(root, { recursive: true, force: true });
  }
}

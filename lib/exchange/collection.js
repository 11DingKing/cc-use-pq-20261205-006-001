import { choice, digest, expect, operationId, shape } from '../format.js';
import { currentRoute } from '../control/directory.js';
import { record } from './history.js';
import { available, findDelivery } from './mailbox.js';

const LEASE_MS = 30_000;

function leaseView(row) {
  return {
    lease: row.id,
    delivery: row.delivery,
    operator: row.operator,
    grant: row.grant ?? null,
    issuedAt: row.offered,
    expiresAt: row.deadline,
    downloadedAt: row.downloaded_at,
    result: row.result,
    finishedAt: row.finished_at,
  };
}

function collectionMode(q, delivery) {
  const route = currentRoute(q, delivery.route);
  return route?.collection_mode === 'case' ? 'case' : 'channel';
}

function parseClaim(value) {
  shape(value, ['claim'], ['grant'], 'collection claim');
  const claim = operationId(value.claim, 'claim');
  const grant = value.grant === undefined ? null : operationId(value.grant, 'grant');
  return { claim, grant };
}

function loadActiveGrant(q, token, deliveryId) {
  const grant = q.get('SELECT * FROM grants WHERE token = ?', token);
  expect(grant && grant.delivery === deliveryId, 'grant_missing',
    'Case authorization is absent for this delivery', 404);
  expect(grant.status === 'active', 'grant_revoked',
    'Case authorization has been revoked or transferred; the ticket can no longer be used', 403);
  return grant;
}

function leaseEvent(q, principal, row, at, kind, details) {
  record(q, at, kind, principal.id, { route: row.route, delivery: row.id, details });
}

// The TLS certificate identifies the workstation endpoint. The lease row records
// which actual handler opened the ticket (operator) and which workstation cert was
// presented (credential). For case-mode leases the grant stays authoritative on
// every later use, so revoking a grant neutralizes even an unexpired ticket.
function loadTicket(q, actor, delivery, token) {
  const lease = q.get('SELECT * FROM leases WHERE id = ? AND delivery = ?', token, delivery.id);
  expect(lease, 'lease_missing', 'Collection authority is absent for this certificate', 404);
  expect(lease.credential === actor.fingerprint, 'lease_missing',
    'Collection authority is bound to another workstation certificate', 404);
  return lease;
}

function requireTicketAuthority(q, actor, delivery, lease) {
  if (lease.grant) {
    const grant = q.get('SELECT * FROM grants WHERE token = ?', lease.grant);
    expect(grant && grant.delivery === delivery.id, 'grant_missing',
      'Case authorization is absent for this ticket', 404);
    expect(grant.status === 'active', 'grant_revoked',
      'Case authorization was revoked or transferred after the ticket was issued', 403);
    return grant;
  }
  expect(lease.operator === actor.id, 'lease_missing',
    'Collection authority is absent for this certificate', 404);
  return null;
}

export function claim(q, actor, deliveryId, value, now) {
  const { claim: token, grant: grantToken } = parseClaim(value);
  const delivery = findDelivery(q, actor, deliveryId);
  expect(available(q, delivery, now) === 'available', 'delivery_unavailable',
    'Delivery is no longer available for collection', 409);
  const mode = collectionMode(q, delivery);
  let grant = null;
  let principal = actor;
  if (mode === 'case') {
    expect(grantToken, 'grant_required',
      'Case-mode delivery requires the handler case authorization token', 403);
    grant = loadActiveGrant(q, grantToken, delivery.id);
    const handler = q.get('SELECT * FROM operators WHERE id = ?', grant.handler);
    expect(handler && handler.role === 'recipient', 'grant_invalid',
      'Grant is not bound to an eligible recipient handler', 409);
    expect(grant.workstation === actor.fingerprint, 'workstation_mismatch',
      'Case authorization is bound to a different registered workstation', 403);
    principal = { id: grant.handler, fingerprint: actor.fingerprint };
  } else {
    expect(grantToken === null, 'grant_not_needed',
      'Channel-mode delivery uses the enrolled recipient certificate without a case grant', 400);
  }

  const previous = q.get('SELECT * FROM leases WHERE id = ?', token);
  if (previous) {
    expect(previous.delivery === deliveryId, 'claim_conflict', 'Claim identity is already used', 409);
    if (previous.grant) {
      expect(previous.grant === grant?.token, 'claim_conflict',
        'Claim identity is already bound to another case authorization', 409);
    } else {
      expect(previous.operator === actor.id && previous.credential === actor.fingerprint,
        'claim_conflict', 'Claim identity is already used', 409);
    }
    expect(previous.deadline > now, 'lease_expired', 'Collection authority has expired', 409);
    return leaseView(previous);
  }

  // An unfinished ticket blocks a new one only while its own authority is still
  // live. A lease whose grant was revoked/transferred remains evidence but no
  // longer blocks the replacement handler's claim.
  const active = q.get(`
    SELECT l.id FROM leases l
      JOIN credentials c ON c.fingerprint = l.credential
      LEFT JOIN grants g ON g.token = l.grant
    WHERE l.delivery = ? AND l.deadline > ? AND l.finished_at IS NULL AND c.enabled = 1
      AND (l.grant IS NULL OR g.status = 'active')
    LIMIT 1`, delivery.id, now);
  expect(!active, 'claim_busy', 'Another collection authority is still active', 409);

  const deadline = Math.min(now + LEASE_MS, delivery.expires);
  const row = q.get(`
    INSERT INTO leases(id, delivery, operator, credential, grant, offered, deadline)
    VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING *`,
  token, delivery.id, principal.id, actor.fingerprint, grant?.token ?? null, now, deadline);
  leaseEvent(q, principal, delivery, now, 'claimed', {
    lease: token, deadline,
    ...(grant ? { grant: grant.token, handler: grant.handler } : {}),
  });
  return leaseView(row);
}

export function authorizeRead(q, actor, deliveryId, token, now) {
  const delivery = findDelivery(q, actor, deliveryId);
  const lease = loadTicket(q, actor, delivery, token);
  requireTicketAuthority(q, actor, delivery, lease);
  expect(available(q, delivery, now) === 'available', 'delivery_unavailable',
    'Delivery is no longer available for collection', 409);
  expect(lease.deadline > now, 'lease_expired', 'Collection authority has expired', 409);
  if (lease.downloaded_at === null) {
    q.run('UPDATE leases SET downloaded_at = ? WHERE id = ?', now, token);
    leaseEvent(q, { id: lease.operator }, delivery, now, 'download-authorized', {
      lease: token, ...(lease.grant ? { grant: lease.grant } : {}),
    });
  }
  return { delivery: delivery.id, envelopeDigest: delivery.envelope_digest, capsule: JSON.parse(delivery.envelope_json) };
}

export function acknowledge(q, actor, deliveryId, value, now) {
  shape(value, ['lease', 'outcome', 'envelopeDigest'], [], 'receipt request');
  const token = operationId(value.lease, 'lease');
  const outcome = choice(value.outcome, 'outcome', ['accepted', 'unreadable']);
  const envelopeDigest = digest(value.envelopeDigest, 'envelopeDigest');
  const delivery = findDelivery(q, actor, deliveryId);
  const lease = loadTicket(q, actor, delivery, token);
  expect(delivery.envelope_digest === envelopeDigest, 'digest_mismatch',
    'Receipt digest does not correspond to the delivery', 409);

  // An already recorded receipt is retried with the original ticket and result;
  // the durable receipt fact is never invalidated by a later authorization change.
  if (lease.finished_at !== null) {
    expect(lease.result === outcome, 'receipt_conflict', 'A different receipt already exists', 409);
    return { ...leaseView(lease), envelopeDigest };
  }

  requireTicketAuthority(q, actor, delivery, lease);
  expect(available(q, delivery, now) === 'available', 'delivery_unavailable',
    'Delivery is no longer available for collection', 409);
  expect(lease.deadline > now, 'lease_expired', 'Collection authority has expired', 409);
  expect(lease.downloaded_at !== null, 'no_download', 'A download has not been authorized', 409);
  const updated = q.get('UPDATE leases SET finished_at = ?, result = ? WHERE id = ? RETURNING *',
    now, outcome, token);
  q.run('UPDATE deliveries SET state = ? WHERE id = ?',
    outcome === 'accepted' ? 'acknowledged' : 'rejected', delivery.id);
  leaseEvent(q, { id: lease.operator }, delivery, now, 'receipt-recorded', {
    lease: token, outcome, envelopeDigest, ...(lease.grant ? { grant: lease.grant } : {}),
  });
  return { ...leaseView(updated), envelopeDigest };
}

import { randomBytes } from 'node:crypto';
import { expect, number, operationId, shape, slug } from '../format.js';
import { currentRoute } from '../control/directory.js';
import { getOperator } from '../control/trust.js';
import { record } from './history.js';
import { available, findDelivery } from './mailbox.js';

export function newGrantToken() {
  return randomBytes(16).toString('hex');
}

export function grantView(row) {
  return {
    grant: row.token,
    delivery: row.delivery,
    handler: row.handler,
    workstation: row.workstation,
    status: row.status,
    issuedAt: row.issued_at,
    issuedBy: row.issued_by,
    revokedAt: row.revoked_at,
    reason: row.revoke_reason,
    replacement: row.replacement,
  };
}

function loadDelivery(q, deliveryId) {
  const id = number(deliveryId, 'delivery', 1, Number.MAX_SAFE_INTEGER);
  const delivery = q.get('SELECT * FROM deliveries WHERE id = ?', id);
  expect(delivery, 'delivery_missing', 'Delivery is not registered', 404);
  return delivery;
}

// Case authorizations exist only on routes explicitly operated in per-case mode;
// routes in the retained 'channel' mode keep the original certificate-wide behavior.
function requireCaseRoute(q, delivery) {
  const route = currentRoute(q, delivery.route);
  expect(route, 'route_missing', 'Route is not registered', 404);
  expect(route.collection_mode === 'case', 'case_mode_required',
    'Route keeps the ordinary channel; case grants require collectionMode "case"', 409);
  return route;
}

function recipientInstitution(q, delivery) {
  const station = getOperator(q, delivery.recipient, 'recipient');
  return station.institution;
}

function requireInstitutionHandler(q, handlerId, institution) {
  const handler = getOperator(q, handlerId, 'recipient');
  expect(handler.institution === institution, 'handler_institution',
    'Case handler must belong to the receiving institution of the route', 409);
  return handler;
}

function activeGrant(q, deliveryId, handlerId) {
  return q.get("SELECT * FROM grants WHERE delivery = ? AND handler = ? AND status = 'active'",
    deliveryId, handlerId);
}

export function assignCase(q, input, now) {
  shape(input, ['delivery', 'handler', 'workstation'], ['grant'], 'case assignment');
  const delivery = loadDelivery(q, input.delivery);
  requireCaseRoute(q, delivery);
  const institution = recipientInstitution(q, delivery);
  const handlerId = slug(input.handler, 'handler');
  requireInstitutionHandler(q, handlerId, institution);
  const workstation = expectDigest(input.workstation, 'workstation');
  const credential = q.get('SELECT * FROM credentials WHERE fingerprint = ?', workstation);
  expect(credential && credential.enabled === 1, 'workstation_missing',
    'Workstation certificate is not currently enrolled', 404);
  expect(credential.operator === delivery.recipient, 'workstation_mismatch',
    'Workstation certificate is not the registered receiving station for this route', 409);

  if (input.grant !== undefined) {
    const token = operationId(input.grant, 'grant');
    const chosen = q.get('SELECT * FROM grants WHERE token = ?', token);
    if (chosen) {
      expect(chosen.delivery === delivery.id && chosen.handler === handlerId &&
        chosen.workstation === workstation, 'grant_conflict',
        'Grant token is already bound to another case or handler', 409);
      return grantView(chosen);
    }
  }
  const existing = activeGrant(q, delivery.id, handlerId);
  if (existing) {
    return grantView(existing);
  }
  const token = input.grant === undefined ? newGrantToken() : operationId(input.grant, 'grant');
  const row = q.get(`
    INSERT INTO grants(token, delivery, handler, workstation, status, issued_at, issued_by)
    VALUES (?, ?, ?, ?, 'active', ?, 'local-admin') RETURNING *`,
    token, delivery.id, handlerId, workstation, now);
  record(q, now, 'case-assigned', 'local-admin', {
    route: delivery.route, delivery: delivery.id,
    details: { grant: token, handler: handlerId, workstation, status: 'active' },
  });
  return grantView(row);
}

export function handoverCase(q, input, now) {
  shape(input, ['delivery', 'from', 'to'], ['reason', 'grant'], 'case handover');
  const delivery = loadDelivery(q, input.delivery);
  requireCaseRoute(q, delivery);
  const institution = recipientInstitution(q, delivery);
  const fromId = slug(input.from, 'from');
  const toId = slug(input.to, 'to');
  expect(fromId !== toId, 'handover_same_handler', 'Handover must name two different handlers', 400);
  requireInstitutionHandler(q, fromId, institution);
  requireInstitutionHandler(q, toId, institution);
  const reason = input.reason === undefined ? 'shift-handover' : slug(input.reason, 'reason');

  const fromGrant = q.get(`
    SELECT * FROM grants WHERE delivery = ? AND handler = ? AND status = 'active'
    ORDER BY issued_at DESC, rowid DESC LIMIT 1`, delivery.id, fromId);
  expect(fromGrant, 'grant_missing', 'Outgoing handler has no active case authorization', 404);

  let toGrant = activeGrant(q, delivery.id, toId);
  let created = false;
  if (!toGrant) {
    const token = input.grant === undefined ? newGrantToken() : operationId(input.grant, 'grant');
    expect(!q.get('SELECT 1 FROM grants WHERE token = ?', token), 'grant_conflict',
      'Grant token is already in use', 409);
    toGrant = q.get(`
      INSERT INTO grants(token, delivery, handler, workstation, status, issued_at, issued_by)
      VALUES (?, ?, ?, ?, 'active', ?, 'local-admin') RETURNING *`,
      token, delivery.id, toId, fromGrant.workstation, now);
    created = true;
    record(q, now, 'case-assigned', 'local-admin', {
      route: delivery.route, delivery: delivery.id,
      details: { grant: token, handler: toId, workstation: fromGrant.workstation, status: 'active',
        handedOverFrom: fromGrant.token },
    });
  }
  q.run(`UPDATE grants SET status = 'transferred', revoked_at = ?, revoke_reason = ?, replacement = ?
    WHERE token = ?`, now, reason, toGrant.token, fromGrant.token);
  const fromUpdated = q.get('SELECT * FROM grants WHERE token = ?', fromGrant.token);
  record(q, now, 'case-handed-over', 'local-admin', {
    route: delivery.route, delivery: delivery.id,
    details: {
      from: fromId, to: toId, reason,
      fromGrant: fromGrant.token, toGrant: toGrant.token, createdGrant: created,
    },
  });
  return {
    delivery: delivery.id,
    reason,
    from: grantView(fromUpdated),
    to: grantView(toGrant),
    createdGrant: created,
  };
}

export function revokeGrant(q, input, now) {
  shape(input, ['grant'], ['reason'], 'grant revocation');
  const token = operationId(input.grant, 'grant');
  const grant = q.get('SELECT * FROM grants WHERE token = ?', token);
  expect(grant, 'grant_missing', 'Case authorization is not registered', 404);
  if (grant.status === 'active') {
    const reason = input.reason === undefined ? 'administrative-revocation' : slug(input.reason, 'reason');
    q.run(`UPDATE grants SET status = 'revoked', revoked_at = ?, revoke_reason = ? WHERE token = ?`,
      now, reason, token);
    record(q, now, 'case-grant-revoked', 'local-admin', {
      route: q.get('SELECT route FROM deliveries WHERE id = ?', grant.delivery).route,
      delivery: grant.delivery,
      details: { grant: token, handler: grant.handler, reason },
    });
  }
  return grantView(q.get('SELECT * FROM grants WHERE token = ?', token));
}

// Read-only evidence view for the workstation: every authorization and every
// collection ticket with its attributed handler, so original and substitute
// receipts can be told apart.
export function caseEvidence(q, actor, deliveryId, now) {
  const delivery = findDelivery(q, actor, deliveryId);
  const route = currentRoute(q, delivery.route);
  const grants = q.all('SELECT * FROM grants WHERE delivery = ? ORDER BY issued_at, rowid', delivery.id)
    .map(grantView);
  const leases = q.all('SELECT * FROM leases WHERE delivery = ? ORDER BY rowid', delivery.id)
    .map((lease) => ({
      lease: lease.id,
      operator: lease.operator,
      credential: lease.credential,
      grant: lease.grant,
      issuedAt: lease.offered,
      expiresAt: lease.deadline,
      downloadedAt: lease.downloaded_at,
      finishedAt: lease.finished_at,
      result: lease.result,
    }));
  return {
    delivery: delivery.id,
    route: delivery.route,
    revision: delivery.revision,
    mode: route?.collection_mode ?? 'channel',
    status: available(q, delivery, now),
    grants,
    leases,
  };
}

function expectDigest(value, field) {
  expect(typeof value === 'string' && /^[0-9a-f]{64}$/.test(value),
    'invalid_digest', `${field} must be a lowercase SHA-256 fingerprint`);
  return value;
}

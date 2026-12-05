import { randomBytes } from 'node:crypto';
import { expect, shape, slug } from '../format.js';
import { record } from '../exchange/history.js';

// A handler is a recipient-role operator inside the cooperating institution.
// Unlike the workstation, a handler does not own a TLS certificate: the shared
// workstation certificate proves the communication endpoint, while the handler
// token and per-case grants are the independent basis for seeing and acting on a
// particular case.

export function newHandlerToken() {
  return randomBytes(16).toString('hex');
}

export function registerHandler(q, input, now) {
  shape(input, ['handler', 'institution'], ['name'], 'handler enrolment');
  const handler = slug(input.handler, 'handler');
  const institution = slug(input.institution, 'institution');
  const existing = q.get('SELECT * FROM operators WHERE id = ?', handler);
  expect(!existing || (existing.role === 'recipient' && existing.institution === institution),
    'operator_conflict', 'Handler identity already belongs to another institution or role', 409);
  if (!existing) {
    q.run('INSERT INTO operators(id, institution, role) VALUES (?, ?, ?)', handler, institution, 'recipient');
  }
  let tokenRow = q.get('SELECT * FROM handler_tokens WHERE handler = ?', handler);
  let token;
  if (tokenRow) {
    expect(tokenRow.enabled === 1, 'handler_disabled', 'Handler token has been disabled', 409);
    token = tokenRow.token;
  } else {
    token = newHandlerToken();
    q.run('INSERT INTO handler_tokens(token, handler, issued_at, enabled) VALUES (?, ?, ?, 1)',
      token, handler, now);
  }
  record(q, now, 'handler-enrolled', 'local-admin', {
    details: { handler, institution, name: input.name ?? null },
  });
  return { handler, institution, role: 'recipient', handlerToken: token };
}

export function disableHandler(q, input, now) {
  shape(input, ['handler'], [], 'handler withdrawal');
  const handler = slug(input.handler, 'handler');
  const row = q.get(`
    SELECT h.*, o.institution FROM handler_tokens h
      JOIN operators o ON o.id = h.handler WHERE h.handler = ?`, handler);
  expect(row, 'handler_missing', 'Handler is not enrolled', 404);
  if (row.enabled) {
    q.run('UPDATE handler_tokens SET enabled = 0 WHERE handler = ?', handler);
    const active = q.all("SELECT token FROM grants WHERE handler = ? AND status = 'active'", handler);
    for (const grant of active) {
      q.run(`UPDATE grants SET status = 'revoked', revoked_at = ?, revoke_reason = 'handler-disabled'
        WHERE token = ?`, now, grant.token);
      record(q, now, 'case-grant-revoked', 'local-admin', {
        delivery: q.get('SELECT delivery FROM grants WHERE token = ?', grant.token).delivery,
        details: { grant: grant.token, handler, reason: 'handler-disabled' },
      });
    }
    record(q, now, 'handler-disabled', 'local-admin', { details: { handler, revokedGrants: active.length } });
  }
  return { handler, enabled: false };
}

// Resolve the bearer handler token presented by the workstation tool. The token is
// independent of the TLS certificate and must remain secret to the handler.
export function resolveHandlerToken(q, token) {
  expect(typeof token === 'string' && /^[0-9a-f]{32}$/.test(token),
    'invalid_handler_token', 'Handler token must contain 32 lowercase hex digits', 400);
  const row = q.get(`
    SELECT h.token, h.handler, h.issued_at, h.enabled, o.institution, o.role
      FROM handler_tokens h JOIN operators o ON o.id = h.handler
      WHERE h.token = ?`, token);
  expect(row && row.enabled === 1 && row.role === 'recipient',
    'handler_unknown', 'Handler token is not enrolled or is disabled', 403);
  return row;
}

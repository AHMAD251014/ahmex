import test from 'node:test';
import assert from 'node:assert/strict';
import { ApiError, apiUrl, isBackendUnavailableError, parseApiResponse, readApiJson, tryReadApiJson } from './safeApi.ts';

test('parseApiResponse parses valid JSON success payloads', async () => {
  const res = new Response(JSON.stringify({ incidents: [{ id: '1' }], total: 1 }), {
    status: 200,
    headers: { 'content-type': 'application/json; charset=utf-8' },
  });
  const parsed = await parseApiResponse<{ incidents: Array<{ id: string }>; total: number }>(res);
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    assert.equal(parsed.data.total, 1);
    assert.equal(parsed.data.incidents[0].id, '1');
  }
});

test('parseApiResponse handles static-host plain-text 404 cleanly per service context without npm start instructions', async () => {
  const resThreats = new Response('The page could not be found\n\nNOT_FOUND', {
    status: 404,
    headers: { 'content-type': 'text/plain; charset=utf-8' },
  });
  const parsedThreats = await parseApiResponse(resThreats, 'Failed to load threats.', 'threats');
  assert.equal(parsedThreats.ok, false);
  if (!parsedThreats.ok) {
    assert.equal(parsedThreats.status, 404);
    assert.equal(parsedThreats.isNonJson, true);
    assert.match(parsedThreats.error, /threat intelligence service is unavailable/i);
    assert.doesNotMatch(parsedThreats.error, /npm start/i);
    assert.doesNotMatch(parsedThreats.error, /Unexpected token/i);
  }

  const resAuth = new Response('The page could not be found\n\nNOT_FOUND', {
    status: 404,
    headers: { 'content-type': 'text/plain; charset=utf-8' },
  });
  const parsedAuth = await parseApiResponse(resAuth, 'Registration failed.', 'auth');
  assert.equal(parsedAuth.ok, false);
  if (!parsedAuth.ok) {
    assert.match(parsedAuth.error, /account service is temporarily unavailable/i);
    assert.doesNotMatch(parsedAuth.error, /threat feed/i);
    assert.doesNotMatch(parsedAuth.error, /npm start/i);
  }
});

test('apiUrl preserves relative API paths when VITE_API_BASE_URL is unset', () => {
  assert.equal(apiUrl('/api/health'), '/api/health');
  assert.equal(apiUrl('api/auth/login'), '/api/auth/login');
  assert.equal(apiUrl('https://example.com/api/health'), 'https://example.com/api/health');
});

test('parseApiResponse handles HTML 502 gateway errors cleanly', async () => {
  const res = new Response('<!DOCTYPE html><html><body>Bad Gateway</body></html>', {
    status: 502,
    headers: { 'content-type': 'text/html' },
  });
  const parsed = await parseApiResponse(res);
  assert.equal(parsed.ok, false);
  if (!parsed.ok) {
    assert.equal(parsed.status, 502);
    assert.equal(parsed.isNonJson, true);
    assert.match(parsed.error, /HTTP 502/);
  }
});

test('readApiJson surfaces server JSON error messages and 429 retry hints', async () => {
  const errRes = new Response(JSON.stringify({ error: 'Invalid indicator format.' }), {
    status: 400,
    headers: { 'content-type': 'application/json' },
  });
  await assert.rejects(
    () => readApiJson(errRes, 'Fallback'),
    (err: unknown) =>
      err instanceof ApiError && err.status === 400 && err.isNonJson === false && err.message === 'Invalid indicator format.',
  );

  const rateRes = new Response('Too Many Requests', {
    status: 429,
    headers: { 'content-type': 'text/plain', 'retry-after': '30' },
  });
  await assert.rejects(
    () => readApiJson(rateRes, 'Fallback'),
    (err: unknown) => err instanceof ApiError && err.status === 429 && /30s/.test(err.message),
  );
});

test('isBackendUnavailableError flags static-host 404 non-JSON and network failures', () => {
  assert.equal(isBackendUnavailableError(new ApiError('Missing', { status: 404, isNonJson: true })), true);
  assert.equal(isBackendUnavailableError(new ApiError('Bad gateway', { status: 502, isNonJson: true })), true);
  assert.equal(isBackendUnavailableError(new TypeError('Failed to fetch')), true);
  assert.equal(isBackendUnavailableError(new ApiError('Bad input', { status: 400, isNonJson: false })), false);
  assert.equal(isBackendUnavailableError(new ApiError('Rate limited', { status: 429, isNonJson: true })), false);
});

test('tryReadApiJson returns null on malformed JSON instead of throwing', async () => {
  const bad = new Response('{not-valid-json', {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });
  assert.equal(await tryReadApiJson(bad), null);
});

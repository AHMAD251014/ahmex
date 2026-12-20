import test from 'node:test';
import assert from 'node:assert/strict';
import { ApiError, isBackendUnavailableError, parseApiResponse, readApiJson, tryReadApiJson } from './safeApi.ts';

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

test('parseApiResponse handles static-host plain-text 404 without SyntaxError', async () => {
  const res = new Response('The page could not be found\n\nNOT_FOUND', {
    status: 404,
    headers: { 'content-type': 'text/plain; charset=utf-8' },
  });
  const parsed = await parseApiResponse(res, 'Failed to load threats.');
  assert.equal(parsed.ok, false);
  if (!parsed.ok) {
    assert.equal(parsed.status, 404);
    assert.equal(parsed.isNonJson, true);
    assert.match(parsed.error, /unavailable on this deployment/i);
    assert.doesNotMatch(parsed.error, /Unexpected token/i);
  }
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

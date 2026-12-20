import test from 'node:test';
import assert from 'node:assert/strict';
import {
  generateOneTimeToken,
  getSmtpConfig,
  getSmtpHealthSummary,
  hashSecretToken,
  maskEmailForLogs,
  verifyHashedToken,
} from './emailService.ts';

test('maskEmailForLogs hides recipient local part while preserving domain', () => {
  assert.equal(maskEmailForLogs('alice.analyst@example.com'), 'a***@example.com');
  assert.equal(maskEmailForLogs('invalid-email'), '***');
});

test('generateOneTimeToken and verifyHashedToken validate exact single-use tokens securely', () => {
  const { rawToken, tokenHash, expiresAt } = generateOneTimeToken(15);
  assert.equal(rawToken.length, 64);
  assert.equal(tokenHash, hashSecretToken(rawToken));
  assert.ok(Date.parse(expiresAt) > Date.now());
  assert.equal(verifyHashedToken(rawToken, tokenHash), true);
  assert.equal(verifyHashedToken('wrong-token', tokenHash), false);
  assert.equal(verifyHashedToken(rawToken, 'not-a-valid-hex'), false);
  assert.equal(verifyHashedToken('', tokenHash), false);
});

test('getSmtpConfig requires complete Brevo SMTP configuration and enforces TLS mode', () => {
  assert.equal(getSmtpConfig({}), null);
  assert.equal(
    getSmtpConfig({
      SMTP_HOST: 'smtp-relay.brevo.com',
      SMTP_PORT: '587',
      SMTP_USER: 'smtp-user@example.com',
      SMTP_PASSWORD: 'test-only-password',
      SMTP_FROM_EMAIL: 'not-an-email',
    }),
    null,
  );

  const startTlsCfg = getSmtpConfig({
    SMTP_HOST: 'smtp-relay.brevo.com',
    SMTP_PORT: '587',
    SMTP_USER: 'smtp-user@example.com',
    SMTP_PASSWORD: 'test-only-password',
    SMTP_FROM_EMAIL: 'noreply@example.com',
  });
  assert.ok(startTlsCfg);
  assert.equal(startTlsCfg.port, 587);
  assert.equal(startTlsCfg.requireTLS, true);
  assert.equal(startTlsCfg.secure, false);

  const defaultBrevoCfg = getSmtpConfig({
    SMTP_USER: 'smtp-user@example.com',
    SMTP_PASSWORD: 'test-only-password',
    SMTP_FROM_EMAIL: 'noreply@example.com',
  });
  assert.ok(defaultBrevoCfg);
  assert.equal(defaultBrevoCfg.host, 'smtp-relay.brevo.com');
  assert.equal(defaultBrevoCfg.port, 587);
  assert.equal(defaultBrevoCfg.requireTLS, true);
  assert.equal(defaultBrevoCfg.secure, false);

  const smtpsCfg = getSmtpConfig({
    SMTP_HOST: 'smtp-relay.brevo.com',
    SMTP_PORT: '465',
    SMTP_USER: 'smtp-user@example.com',
    SMTP_PASSWORD: 'test-only-password',
    SMTP_FROM_EMAIL: 'noreply@example.com',
  });
  assert.ok(smtpsCfg);
  assert.equal(smtpsCfg.secure, true);
});

test('getSmtpHealthSummary never exposes credentials', () => {
  const unconfigured = getSmtpHealthSummary({});
  assert.deepEqual(unconfigured, { status: 'NOT CONFIGURED' });

  const configured = getSmtpHealthSummary({
    SMTP_HOST: 'smtp-relay.brevo.com',
    SMTP_PORT: '587',
    SMTP_USER: 'secret-user',
    SMTP_PASSWORD: 'super-secret-password',
    SMTP_FROM_EMAIL: 'noreply@example.com',
  });
  assert.equal(configured.status, 'CONFIGURED');
  assert.equal(configured.host, 'smtp-relay.brevo.com');
  assert.equal(configured.port, 587);
  assert.equal(configured.tlsMode, 'STARTTLS');
  const serialized = JSON.stringify(configured);
  assert.equal(serialized.includes('secret-user'), false);
  assert.equal(serialized.includes('super-secret-password'), false);
});

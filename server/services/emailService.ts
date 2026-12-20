import crypto from 'node:crypto';
import nodemailer, { type Transporter } from 'nodemailer';

export interface SmtpConfig {
  host: string;
  port: number;
  secure: boolean;
  requireTLS: boolean;
  user: string;
  pass: string;
  fromEmail: string;
}

export interface EmailSendResult {
  configured: boolean;
  delivered: boolean;
  messageId?: string;
  error?: string;
}

const EMAIL_BASIC_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function maskEmailForLogs(email: string): string {
  const trimmed = email.trim();
  const atIdx = trimmed.indexOf('@');
  if (atIdx <= 0) return '***';
  const local = trimmed.slice(0, atIdx);
  const domain = trimmed.slice(atIdx + 1);
  return `${local[0]}***@${domain}`;
}

export function hashSecretToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

export function verifyHashedToken(candidate: string, expectedHex: string): boolean {
  if (!candidate || !expectedHex) return false;
  const candidateBuf = crypto.createHash('sha256').update(candidate).digest();
  let expectedBuf: Buffer;
  try {
    expectedBuf = Buffer.from(expectedHex, 'hex');
  } catch {
    return false;
  }
  if (candidateBuf.length !== expectedBuf.length || expectedBuf.length === 0) return false;
  return crypto.timingSafeEqual(candidateBuf, expectedBuf);
}

export function generateOneTimeToken(ttlMinutes: number): {
  rawToken: string;
  tokenHash: string;
  expiresAt: string;
} {
  const rawToken = crypto.randomBytes(32).toString('hex');
  return {
    rawToken,
    tokenHash: hashSecretToken(rawToken),
    expiresAt: new Date(Date.now() + ttlMinutes * 60_000).toISOString(),
  };
}

export function getFrontendBaseUrl(): string {
  const candidates = [process.env.ALLOWED_ORIGINS, process.env.APP_URL].filter(Boolean).join(',');
  for (const part of candidates.split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
        return parsed.origin;
      }
    } catch {
      // ignore invalid origin
    }
  }
  return 'https://ahmex-chi.vercel.app';
}

export function getSmtpConfig(env: NodeJS.ProcessEnv = process.env): SmtpConfig | null {
  const host = env.SMTP_HOST?.trim() || 'smtp-relay.brevo.com';
  const portRaw = Number(env.SMTP_PORT?.trim() || '587');
  const port = Number.isInteger(portRaw) && portRaw >= 1 && portRaw <= 65535 ? portRaw : 587;
  const user = env.SMTP_USER?.trim() || '';
  const pass = env.SMTP_PASSWORD?.trim() || '';
  const fromCandidate = env.SMTP_FROM_EMAIL?.trim() || '';

  if (!host || !user || !pass || !fromCandidate || !EMAIL_BASIC_PATTERN.test(fromCandidate)) {
    return null;
  }

  return {
    host,
    port,
    secure: port === 465,
    requireTLS: port === 587,
    user,
    pass,
    fromEmail: fromCandidate,
  };
}

export function isSmtpConfigured(env: NodeJS.ProcessEnv = process.env): boolean {
  return getSmtpConfig(env) !== null;
}

export function getSmtpHealthSummary(env: NodeJS.ProcessEnv = process.env): {
  status: 'CONFIGURED' | 'NOT CONFIGURED';
  host?: string;
  port?: number;
  tlsMode?: 'SMTPS' | 'STARTTLS' | 'CUSTOM';
} {
  const cfg = getSmtpConfig(env);
  if (!cfg) {
    return { status: 'NOT CONFIGURED' };
  }
  return {
    status: 'CONFIGURED',
    host: cfg.host,
    port: cfg.port,
    tlsMode: cfg.port === 465 ? 'SMTPS' : cfg.port === 587 ? 'STARTTLS' : 'CUSTOM',
  };
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function createTransporter(cfg: SmtpConfig): Transporter {
  return nodemailer.createTransport({
    host: cfg.host,
    port: cfg.port,
    secure: cfg.secure,
    requireTLS: cfg.requireTLS,
    auth: {
      user: cfg.user,
      pass: cfg.pass,
    },
    tls: {
      minVersion: 'TLSv1.2',
      rejectUnauthorized: true,
    },
    connectionTimeout: 10_000,
    greetingTimeout: 10_000,
    socketTimeout: 15_000,
  });
}

async function sendMailSafe(params: {
  to: string;
  subject: string;
  text: string;
  html: string;
  kind: 'verification' | 'password_reset';
}): Promise<EmailSendResult> {
  const cfg = getSmtpConfig();
  if (!cfg) {
    return {
      configured: false,
      delivered: false,
      error: 'SMTP email delivery is not configured.',
    };
  }

  const transporter = createTransporter(cfg);
  try {
    const info = await transporter.sendMail({
      from: `AHMEX Security <${cfg.fromEmail}>`,
      to: params.to,
      subject: params.subject,
      text: params.text,
      html: params.html,
    });

    const accepted = Array.isArray(info.accepted) ? info.accepted : [];
    const recipientAccepted = accepted.length > 0;
    if (!recipientAccepted) {
      console.error(`[email] SMTP rejected ${params.kind} message for ${maskEmailForLogs(params.to)}`);
      return {
        configured: true,
        delivered: false,
        error: 'The email provider did not accept the recipient address.',
      };
    }

    console.log(`[email] SMTP accepted ${params.kind} message for ${maskEmailForLogs(params.to)}`);
    return {
      configured: true,
      delivered: true,
      messageId: info.messageId,
    };
  } catch (err) {
    const reason = err instanceof Error ? err.name : 'UnknownError';
    console.error(`[email] Failed to send ${params.kind} email (${maskEmailForLogs(params.to)}): ${reason}`);
    return {
      configured: true,
      delivered: false,
      error: 'Email delivery failed via SMTP provider.',
    };
  } finally {
    transporter.close();
  }
}

export async function sendVerificationEmail(params: {
  to: string;
  displayName: string;
  rawToken: string;
}): Promise<EmailSendResult> {
  const baseUrl = getFrontendBaseUrl();
  const safeName = escapeHtml(params.displayName);
  const link = baseUrl
    ? `${baseUrl}/verify-email?email=${encodeURIComponent(params.to)}&token=${encodeURIComponent(params.rawToken)}`
    : '';

  const text = link
    ? [
        `Hello ${params.displayName},`,
        '',
        'Thank you for creating an AHMEX account. Verify your email address using the link below (valid for 24 hours):',
        link,
        '',
        'If you did not create this account, you can safely ignore this message.',
      ].join('\n')
    : [
        `Hello ${params.displayName},`,
        '',
        'Thank you for creating an AHMEX account. Use this verification token inside AHMEX (valid for 24 hours):',
        params.rawToken,
        '',
        'If you did not create this account, you can safely ignore this message.',
      ].join('\n');

  const actionHtml = link
    ? `<p style="margin:24px 0;"><a href="${escapeHtml(link)}" style="display:inline-block;background:#3B82F6;color:#FFFFFF;text-decoration:none;padding:12px 22px;border-radius:8px;font-weight:600;font-size:14px;">Verify Email Address</a></p>
       <p style="font-size:12px;color:#94A3B8;word-break:break-all;">Or paste this link into your browser:<br/>${escapeHtml(link)}</p>`
    : `<p style="margin:20px 0;font-family:monospace;font-size:12px;background:#080D18;color:#22D3EE;padding:12px;border-radius:6px;word-break:break-all;">${escapeHtml(params.rawToken)}</p>`;

  const html = `
    <div style="font-family:Arial,sans-serif;background:#080D18;color:#F8FAFC;padding:32px;">
      <div style="max-width:520px;margin:0 auto;background:#111C2E;border:1px solid #1E293B;border-radius:12px;padding:28px;">
        <h1 style="margin:0 0 8px;font-size:18px;color:#F8FAFC;">Verify your AHMEX email</h1>
        <p style="margin:0 0 16px;font-size:14px;color:#CBD5E1;">Hello ${safeName},</p>
        <p style="margin:0;font-size:14px;color:#CBD5E1;">Please confirm your email address to complete your AHMEX account setup. This link expires in 24 hours.</p>
        ${actionHtml}
        <p style="margin:24px 0 0;font-size:12px;color:#64748B;">If you did not create this account, you can safely ignore this email.</p>
      </div>
    </div>
  `.trim();

  return sendMailSafe({
    to: params.to,
    subject: 'Verify your AHMEX email address',
    text,
    html,
    kind: 'verification',
  });
}

export async function sendPasswordResetEmail(params: {
  to: string;
  displayName: string;
  rawToken: string;
}): Promise<EmailSendResult> {
  const baseUrl = getFrontendBaseUrl();
  const safeName = escapeHtml(params.displayName);
  const link = baseUrl
    ? `${baseUrl}/reset-password?email=${encodeURIComponent(params.to)}&token=${encodeURIComponent(params.rawToken)}`
    : '';

  const text = link
    ? [
        `Hello ${params.displayName},`,
        '',
        'A password reset was requested for your AHMEX account. Open the link below to choose a new password (valid for 15 minutes, single use):',
        link,
        '',
        'If you did not request this reset, ignore this message — your current password remains unchanged.',
      ].join('\n')
    : [
        `Hello ${params.displayName},`,
        '',
        'A password reset was requested for your AHMEX account. Use this one-time token to complete the reset (valid for 15 minutes):',
        params.rawToken,
        '',
        'If you did not request this reset, ignore this message — your current password remains unchanged.',
      ].join('\n');

  const actionHtml = link
    ? `<p style="margin:24px 0;"><a href="${escapeHtml(link)}" style="display:inline-block;background:#3B82F6;color:#FFFFFF;text-decoration:none;padding:12px 22px;border-radius:8px;font-weight:600;font-size:14px;">Reset Password</a></p>
       <p style="font-size:12px;color:#94A3B8;word-break:break-all;">Or paste this link into your browser:<br/>${escapeHtml(link)}</p>`
    : `<p style="margin:20px 0;font-family:monospace;font-size:12px;background:#080D18;color:#22D3EE;padding:12px;border-radius:6px;word-break:break-all;">${escapeHtml(params.rawToken)}</p>`;

  const html = `
    <div style="font-family:Arial,sans-serif;background:#080D18;color:#F8FAFC;padding:32px;">
      <div style="max-width:520px;margin:0 auto;background:#111C2E;border:1px solid #1E293B;border-radius:12px;padding:28px;">
        <h1 style="margin:0 0 8px;font-size:18px;color:#F8FAFC;">Reset your AHMEX password</h1>
        <p style="margin:0 0 16px;font-size:14px;color:#CBD5E1;">Hello ${safeName},</p>
        <p style="margin:0;font-size:14px;color:#CBD5E1;">We received a request to reset your password. This link expires in 15 minutes and can be used once.</p>
        ${actionHtml}
        <p style="margin:24px 0 0;font-size:12px;color:#64748B;">If you did not request a password reset, you can safely ignore this email.</p>
      </div>
    </div>
  `.trim();

  return sendMailSafe({
    to: params.to,
    subject: 'Reset your AHMEX password',
    text,
    html,
    kind: 'password_reset',
  });
}

export async function verifySmtpConnection(): Promise<{ ok: boolean; error?: string }> {
  const cfg = getSmtpConfig();
  if (!cfg) {
    return { ok: false, error: 'SMTP is not configured.' };
  }
  const transporter = createTransporter(cfg);
  try {
    await transporter.verify();
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.name : 'SmtpVerifyFailed' };
  } finally {
    transporter.close();
  }
}

import crypto from 'node:crypto';
import { Router } from 'express';
import { z } from 'zod';
import { hashPassword, loadDb, saveDb, verifyPassword } from '../db/store.ts';
import {
  DEMO_WORKSPACE_EMAIL,
  DEMO_WORKSPACE_ID,
  attachOptionalUser,
  clearSessionCookie,
  extractRequestToken,
  isDemoAccount,
  requireAuth,
  requireNonDemo,
  revokeAuthToken,
  setSessionCookie,
  signAuthToken,
  toPublicUser,
  type AuthenticatedRequest,
} from '../middleware/auth.ts';
import { createRateLimiter } from '../middleware/rateLimit.ts';
import {
  generateOneTimeToken,
  isSmtpConfigured,
  sendPasswordResetEmail,
  sendVerificationEmail,
  verifyHashedToken,
} from '../services/emailService.ts';

const router = Router();
const authLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 20, keyPrefix: 'auth' });
const emailActionLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 5, keyPrefix: 'email-action' });

const RegisterSchema = z.object({
  displayName: z.string().trim().min(2, 'Display name must be at least 2 characters.').max(80),
  email: z.string().trim().email('Enter a valid email address.').max(120),
  password: z.string().min(8, 'Password must be at least 8 characters.').max(128),
  organization: z.string().trim().max(100).optional(),
});

const LoginSchema = z.object({
  email: z.string().trim().email('Enter a valid email address.'),
  password: z.string().min(1, 'Password is required.'),
});

const ResetRequestSchema = z.object({
  email: z.string().trim().email('Enter a valid email address.'),
});

const VerifyEmailSchema = z.object({
  email: z.string().trim().email('Enter a valid email address.'),
  token: z.string().trim().min(16, 'Invalid verification token.').max(128),
});

const ResetConfirmSchema = z
  .object({
    email: z.string().trim().email('Enter a valid email address.'),
    code: z.string().trim().min(6).max(128).optional(),
    token: z.string().trim().min(6).max(128).optional(),
    newPassword: z.string().min(8, 'New password must be at least 8 characters.').max(128),
  })
  .refine((data) => Boolean(data.token || data.code), {
    message: 'Reset token is required.',
  });

const ProfilePatchSchema = z.object({
  displayName: z.string().trim().min(2).max(80).optional(),
  organization: z.string().trim().max(100).optional(),
  preferences: z
    .object({
      showDemoBanner: z.boolean().optional(),
      aiExplanationsEnabled: z.boolean().optional(),
      alertCriticalAdvisories: z.boolean().optional(),
      alertHighConfidenceIndicators: z.boolean().optional(),
      alertMajorIncidents: z.boolean().optional(),
      alertExploitedVulnerabilities: z.boolean().optional(),
      alertSyncFailures: z.boolean().optional(),
      alertFocusCountries: z.array(z.enum(['PK', 'IN', 'IL'])).max(3).optional(),
    })
    .optional(),
});

const ChangePasswordSchema = z.object({
  currentPassword: z.string().min(1, 'Enter your current password.'),
  newPassword: z.string().min(8, 'New password must be at least 8 characters.').max(128),
});

router.post('/register', authLimiter, async (req, res) => {
  const parsed = RegisterSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid registration data.' });
    return;
  }

  const db = loadDb();
  const normalizedEmail = parsed.data.email.toLowerCase();
  if (db.users.some((u) => u.email.toLowerCase() === normalizedEmail)) {
    res.status(409).json({ error: 'An account with this email already exists.' });
    return;
  }

  const smtpConfigured = isSmtpConfigured();
  const verificationToken = smtpConfigured ? generateOneTimeToken(60 * 24) : null;

  const newUser = {
    id: crypto.randomUUID(),
    displayName: parsed.data.displayName,
    email: normalizedEmail,
    passwordHash: hashPassword(parsed.data.password),
    role: 'member' as const,
    organization: parsed.data.organization || undefined,
    createdAt: new Date().toISOString(),
    emailVerified: false,
    ...(verificationToken
      ? {
          emailVerificationTokenHash: verificationToken.tokenHash,
          emailVerificationExpiresAt: verificationToken.expiresAt,
        }
      : {}),
  };

  db.users.push(newUser);
  saveDb(db);

  let emailVerificationSent = false;
  if (smtpConfigured && verificationToken) {
    const mailRes = await sendVerificationEmail({
      to: newUser.email,
      displayName: newUser.displayName,
      rawToken: verificationToken.rawToken,
    });
    emailVerificationSent = mailRes.delivered;
  }

  const token = signAuthToken({ sub: newUser.id, email: newUser.email, role: newUser.role });
  setSessionCookie(req, res, token);
  res.status(201).json({
    token,
    user: toPublicUser(newUser),
    emailDeliveryConfigured: smtpConfigured,
    emailVerificationSent,
  });
});

router.post('/login', authLimiter, (req, res) => {
  const parsed = LoginSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid login credentials.' });
    return;
  }

  const db = loadDb();
  const normalizedEmail = parsed.data.email.toLowerCase();
  const user = db.users.find((u) => u.email.toLowerCase() === normalizedEmail);
  if (!user || !verifyPassword(parsed.data.password, user.passwordHash)) {
    res.status(401).json({ error: 'Invalid email or password.' });
    return;
  }

  const token = signAuthToken({ sub: user.id, email: user.email, role: user.role });
  setSessionCookie(req, res, token);
  res.json({
    token,
    user: toPublicUser(user),
  });
});

// Sandboxed Demo Workspace session without hardcoded passwords in code
router.post('/demo-workspace', authLimiter, (req, res) => {
  const db = loadDb();
  let user = db.users.find((u) => u.email.toLowerCase() === DEMO_WORKSPACE_EMAIL);
  if (!user) {
    user = {
      id: DEMO_WORKSPACE_ID,
      displayName: 'Demo Workspace Analyst',
      email: DEMO_WORKSPACE_EMAIL,
      passwordHash: hashPassword(crypto.randomBytes(24).toString('hex')),
      role: 'member',
      organization: 'AHMEX Read-Only Evaluation Sandbox',
      createdAt: new Date().toISOString(),
    };
    db.users.push(user);
    saveDb(db);
  }

  const token = signAuthToken({ sub: user.id, email: user.email, role: user.role }, 60 * 60 * 4);
  setSessionCookie(req, res, token);
  res.json({
    token,
    isDemo: true,
    user: toPublicUser(user),
  });
});

router.post('/verify-email', authLimiter, (req, res) => {
  const parsed = VerifyEmailSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid verification request.' });
    return;
  }
  const db = loadDb();
  const user = db.users.find((u) => u.email.toLowerCase() === parsed.data.email.toLowerCase());
  if (!user || isDemoAccount(user)) {
    res.status(400).json({ error: 'Invalid or expired verification link.' });
    return;
  }
  if (user.emailVerified) {
    res.json({ ok: true, alreadyVerified: true, message: 'Email address is already verified.' });
    return;
  }
  if (!user.emailVerificationTokenHash || !user.emailVerificationExpiresAt) {
    res.status(400).json({ error: 'Invalid or expired verification link.' });
    return;
  }
  if (Date.parse(user.emailVerificationExpiresAt) < Date.now()) {
    delete user.emailVerificationTokenHash;
    delete user.emailVerificationExpiresAt;
    saveDb(db);
    res.status(400).json({ error: 'Verification link has expired. Request a new email from your profile.' });
    return;
  }
  if (!verifyHashedToken(parsed.data.token, user.emailVerificationTokenHash)) {
    res.status(400).json({ error: 'Invalid verification token.' });
    return;
  }
  user.emailVerified = true;
  delete user.emailVerificationTokenHash;
  delete user.emailVerificationExpiresAt;
  saveDb(db);
  res.json({ ok: true, message: 'Your email address has been verified.' });
});

router.post('/verify-email/resend', emailActionLimiter, requireAuth, requireNonDemo, async (req: AuthenticatedRequest, res) => {
  const db = loadDb();
  const user = db.users.find((u) => u.id === req.user!.id);
  if (!user) {
    res.status(404).json({ error: 'Account not found.' });
    return;
  }
  if (user.emailVerified) {
    res.json({ ok: true, alreadyVerified: true, emailDeliveryConfigured: isSmtpConfigured(), message: 'Email is already verified.' });
    return;
  }
  if (!isSmtpConfigured()) {
    res.status(503).json({
      ok: false,
      emailDeliveryConfigured: false,
      error: 'Email verification delivery requires Brevo SMTP configuration on the backend server.',
    });
    return;
  }
  const verificationToken = generateOneTimeToken(60 * 24);
  user.emailVerificationTokenHash = verificationToken.tokenHash;
  user.emailVerificationExpiresAt = verificationToken.expiresAt;
  saveDb(db);

  const mailRes = await sendVerificationEmail({
    to: user.email,
    displayName: user.displayName,
    rawToken: verificationToken.rawToken,
  });
  if (!mailRes.delivered) {
    delete user.emailVerificationTokenHash;
    delete user.emailVerificationExpiresAt;
    saveDb(db);
    res.status(503).json({
      ok: false,
      emailDeliveryConfigured: true,
      error: 'Unable to send verification email right now. Please try again later.',
    });
    return;
  }
  res.json({
    ok: true,
    emailDeliveryConfigured: true,
    emailVerificationSent: true,
    message: 'Verification email accepted by mail provider. Please check your inbox and spam folder.',
  });
});

router.post('/reset-password/request', emailActionLimiter, async (req, res) => {
  const parsed = ResetRequestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid email.' });
    return;
  }
  if (!isSmtpConfigured()) {
    res.json({
      ok: true,
      message:
        'Password reset emails require Brevo SMTP configuration on the backend server, which is not configured in this environment. Signed-in users can update their password inside Settings.',
      emailDeliveryConfigured: false,
    });
    return;
  }

  const normalizedEmail = parsed.data.email.toLowerCase();
  const neutralMessage =
    'If an account matches that email address, a password reset link has been submitted to our mail provider. The link expires in 15 minutes.';

  const db = loadDb();
  const user = db.users.find((u) => u.email.toLowerCase() === normalizedEmail);
  if (!user || isDemoAccount(user)) {
    res.json({
      ok: true,
      message: neutralMessage,
      emailDeliveryConfigured: true,
    });
    return;
  }

  const resetToken = generateOneTimeToken(15);
  user.resetCodeHash = resetToken.tokenHash;
  user.resetCodeExpiresAt = resetToken.expiresAt;
  saveDb(db);

  const mailRes = await sendPasswordResetEmail({
    to: user.email,
    displayName: user.displayName,
    rawToken: resetToken.rawToken,
  });

  if (!mailRes.delivered) {
    delete user.resetCodeHash;
    delete user.resetCodeExpiresAt;
    saveDb(db);
    res.status(503).json({
      error: 'Unable to send password reset email right now. Please try again later.',
      emailDeliveryConfigured: true,
    });
    return;
  }

  res.json({
    ok: true,
    message: neutralMessage,
    emailDeliveryConfigured: true,
  });
});

router.post('/reset-password/confirm', authLimiter, (req, res) => {
  const parsed = ResetConfirmSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid password reset submission.' });
    return;
  }
  const candidateToken = (parsed.data.token || parsed.data.code || '').trim();
  const db = loadDb();
  const user = db.users.find((u) => u.email.toLowerCase() === parsed.data.email.toLowerCase());
  if (!user || isDemoAccount(user) || !user.resetCodeHash || !user.resetCodeExpiresAt) {
    res.status(400).json({ error: 'Invalid or expired reset link.' });
    return;
  }
  if (Date.parse(user.resetCodeExpiresAt) < Date.now()) {
    delete user.resetCodeHash;
    delete user.resetCodeExpiresAt;
    saveDb(db);
    res.status(400).json({ error: 'Reset link has expired. Please request a new one.' });
    return;
  }
  if (!verifyHashedToken(candidateToken, user.resetCodeHash)) {
    res.status(400).json({ error: 'Invalid reset token.' });
    return;
  }
  user.passwordHash = hashPassword(parsed.data.newPassword);
  delete user.resetCodeHash;
  delete user.resetCodeExpiresAt;
  saveDb(db);
  res.json({ ok: true, message: 'Password updated successfully. You can now sign in with your new password.' });
});

router.get('/session', attachOptionalUser, (req: AuthenticatedRequest, res) => {
  res.json({ user: req.user ?? null });
});

router.post('/logout', (req, res) => {
  revokeAuthToken(extractRequestToken(req));
  clearSessionCookie(req, res);
  res.json({ ok: true });
});

router.post('/change-password', authLimiter, requireAuth, requireNonDemo, (req: AuthenticatedRequest, res) => {
  const parsed = ChangePasswordSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid password change request.' });
    return;
  }
  const db = loadDb();
  const user = db.users.find((u) => u.id === req.user!.id);
  if (!user) {
    res.status(404).json({ error: 'Account not found.' });
    return;
  }
  if (isDemoAccount(user)) {
    res.status(403).json({ error: 'Password changes are disabled for the shared Demo Workspace account.' });
    return;
  }
  if (!verifyPassword(parsed.data.currentPassword, user.passwordHash)) {
    res.status(401).json({ error: 'Current password is incorrect.' });
    return;
  }
  user.passwordHash = hashPassword(parsed.data.newPassword);
  saveDb(db);
  res.json({ ok: true, message: 'Password updated successfully.' });
});

export const profileRouter = Router();

profileRouter.get('/', requireAuth, (req: AuthenticatedRequest, res) => {
  res.json({ user: req.user });
});

profileRouter.patch('/', requireAuth, requireNonDemo, (req: AuthenticatedRequest, res) => {
  const parsed = ProfilePatchSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid profile update.' });
    return;
  }
  const db = loadDb();
  const user = db.users.find((u) => u.id === req.user!.id);
  if (!user) {
    res.status(404).json({ error: 'Account not found.' });
    return;
  }
  if (parsed.data.displayName) user.displayName = parsed.data.displayName;
  if (parsed.data.organization !== undefined) user.organization = parsed.data.organization || undefined;
  if (parsed.data.preferences) {
    const existing = user.preferences ?? {
      showDemoBanner: true,
      aiExplanationsEnabled: true,
      alertCriticalAdvisories: true,
      alertHighConfidenceIndicators: true,
      alertMajorIncidents: true,
      alertExploitedVulnerabilities: true,
      alertSyncFailures: false,
      alertFocusCountries: ['PK', 'IN', 'IL'],
    };
    user.preferences = {
      showDemoBanner: parsed.data.preferences.showDemoBanner ?? existing.showDemoBanner,
      aiExplanationsEnabled: parsed.data.preferences.aiExplanationsEnabled ?? existing.aiExplanationsEnabled,
      alertCriticalAdvisories: parsed.data.preferences.alertCriticalAdvisories ?? existing.alertCriticalAdvisories ?? true,
      alertHighConfidenceIndicators:
        parsed.data.preferences.alertHighConfidenceIndicators ?? existing.alertHighConfidenceIndicators ?? true,
      alertMajorIncidents: parsed.data.preferences.alertMajorIncidents ?? existing.alertMajorIncidents ?? true,
      alertExploitedVulnerabilities:
        parsed.data.preferences.alertExploitedVulnerabilities ?? existing.alertExploitedVulnerabilities ?? true,
      alertSyncFailures: parsed.data.preferences.alertSyncFailures ?? existing.alertSyncFailures ?? false,
      alertFocusCountries: parsed.data.preferences.alertFocusCountries ?? existing.alertFocusCountries ?? ['PK', 'IN', 'IL'],
    };
  }
  saveDb(db);
  res.json({
    user: toPublicUser(user),
  });
});

export default router;

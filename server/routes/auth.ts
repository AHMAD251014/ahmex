import crypto from 'node:crypto';
import { Router } from 'express';
import { z } from 'zod';
import { hashPassword, loadDb, saveDb, verifyPassword } from '../db/store.ts';
import {
  attachOptionalUser,
  clearSessionCookie,
  requireAuth,
  setSessionCookie,
  signAuthToken,
  toPublicUser,
  type AuthenticatedRequest,
} from '../middleware/auth.ts';
import { createRateLimiter } from '../middleware/rateLimit.ts';

const router = Router();
const authLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 20, keyPrefix: 'auth' });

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

const ResetConfirmSchema = z.object({
  email: z.string().trim().email(),
  code: z.string().trim().min(6).max(16),
  newPassword: z.string().min(8).max(128),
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

router.post('/register', authLimiter, (req, res) => {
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

  const newUser = {
    id: crypto.randomUUID(),
    displayName: parsed.data.displayName,
    email: normalizedEmail,
    passwordHash: hashPassword(parsed.data.password),
    role: 'member' as const,
    organization: parsed.data.organization || undefined,
    createdAt: new Date().toISOString(),
  };

  db.users.push(newUser);
  saveDb(db);

  const token = signAuthToken({ sub: newUser.id, email: newUser.email, role: newUser.role });
  setSessionCookie(req, res, token);
  res.status(201).json({
    token,
    user: {
      id: newUser.id,
      displayName: newUser.displayName,
      email: newUser.email,
      role: newUser.role,
      organization: newUser.organization,
      createdAt: newUser.createdAt,
    },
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
    user: {
      id: user.id,
      displayName: user.displayName,
      email: user.email,
      role: user.role,
      organization: user.organization,
      createdAt: user.createdAt,
    },
  });
});

// Sandboxed Demo Workspace session without hardcoded passwords in code
router.post('/demo-workspace', authLimiter, (req, res) => {
  const db = loadDb();
  const demoEmail = 'demo-workspace@ahmex.local';
  let user = db.users.find((u) => u.email === demoEmail);
  if (!user) {
    user = {
      id: 'demo-workspace-user',
      displayName: 'Demo Workspace Analyst',
      email: demoEmail,
      passwordHash: hashPassword(crypto.randomBytes(24).toString('hex')),
      role: 'member',
      organization: 'AHMEX Evaluation Sandbox',
      createdAt: new Date().toISOString(),
    };
    db.users.push(user);
    saveDb(db);
  }

  const token = signAuthToken({ sub: user.id, email: user.email, role: user.role });
  setSessionCookie(req, res, token);
  res.json({
    token,
    user: {
      id: user.id,
      displayName: user.displayName,
      email: user.email,
      role: user.role,
      organization: user.organization,
      createdAt: user.createdAt,
    },
  });
});

router.post('/reset-password/request', authLimiter, (req, res) => {
  const parsed = ResetRequestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid email.' });
    return;
  }
  // Security fix: Never expose verification codes in HTTP responses.
  // Production email delivery requires an external SMTP provider secret.
  res.json({
    message:
      'Password reset emails require an SMTP mail provider, which is not configured in this environment. If you are signed in, update your password inside Settings.',
    emailDeliveryConfigured: false,
  });
});

router.post('/reset-password/confirm', authLimiter, (req, res) => {
  const parsed = ResetConfirmSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid password reset submission.' });
    return;
  }
  const db = loadDb();
  const user = db.users.find((u) => u.email.toLowerCase() === parsed.data.email.toLowerCase());
  if (!user || !user.resetCodeHash || !user.resetCodeExpiresAt) {
    res.status(400).json({ error: 'Invalid or expired reset code.' });
    return;
  }
  if (Date.parse(user.resetCodeExpiresAt) < Date.now()) {
    res.status(400).json({ error: 'Reset code has expired.' });
    return;
  }
  const candidateHash = crypto.createHash('sha256').update(parsed.data.code.toUpperCase()).digest('hex');
  if (candidateHash !== user.resetCodeHash) {
    res.status(400).json({ error: 'Invalid reset verification code.' });
    return;
  }
  user.passwordHash = hashPassword(parsed.data.newPassword);
  delete user.resetCodeHash;
  delete user.resetCodeExpiresAt;
  saveDb(db);
  res.json({ message: 'Password updated successfully. You can now sign in with your new password.' });
});

router.get('/session', attachOptionalUser, (req: AuthenticatedRequest, res) => {
  res.json({ user: req.user ?? null });
});

router.post('/logout', (req, res) => {
  clearSessionCookie(req, res);
  res.json({ ok: true });
});

router.post('/change-password', authLimiter, requireAuth, (req: AuthenticatedRequest, res) => {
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
  if (user.email === 'demo-workspace@ahmex.local') {
    res.status(400).json({ error: 'Password changes are disabled for the shared Demo Workspace account.' });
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

profileRouter.patch('/', requireAuth, (req: AuthenticatedRequest, res) => {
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

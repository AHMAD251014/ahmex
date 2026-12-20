import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import type {
  AcademyProgressState,
  FootprintAssetType,
  SavedReport,
  SourceEvidenceEntry,
  ThreatIncident,
  ThreatIngestionMeta,
  ThreatSyncLog,
  UserPreferences,
} from '../../src/types/ahmex.ts';

export interface StoredUser {
  id: string;
  displayName: string;
  email: string;
  passwordHash: string;
  role: 'analyst' | 'member';
  organization?: string;
  preferences?: UserPreferences;
  createdAt: string;
  emailVerified?: boolean;
  emailVerificationTokenHash?: string;
  emailVerificationExpiresAt?: string;
  resetCodeHash?: string;
  resetCodeExpiresAt?: string;
}

export interface StoredAssessment {
  id: string;
  userId: string;
  assetType: FootprintAssetType;
  assetIdentifier: string;
  exposureScore: number;
  summary: string;
  findings?: Array<{
    title: string;
    severity: string;
    evidence: string;
    recommendation: string;
  }>;
  recommendations?: string[];
  sourcesChecked?: SourceEvidenceEntry[];
  limitations?: string[];
  createdAt: string;
}

interface DatabaseSchema {
  users: StoredUser[];
  reports: SavedReport[];
  assessments: StoredAssessment[];
  academyProgress: Record<string, AcademyProgressState>;
  syncLogs: ThreatSyncLog[];
  cachedIncidents?: ThreatIncident[];
  threatIngestionMeta?: ThreatIngestionMeta;
}

const IS_SERVERLESS = Boolean(process.env.VERCEL || process.env.AWS_LAMBDA_FUNCTION_NAME);
let activeDataDir = IS_SERVERLESS
  ? path.join(os.tmpdir(), 'ahmex-data')
  : path.resolve(process.cwd(), 'server', 'data');
let activeDbFile = path.join(activeDataDir, 'ahmex-db.json');
let memoryFallbackDb: DatabaseSchema | null = null;

const DEFAULT_DB: DatabaseSchema = {
  users: [],
  reports: [],
  assessments: [],
  academyProgress: {},
  syncLogs: [],
  cachedIncidents: [],
};

function ensureDbDir(): boolean {
  try {
    if (!fs.existsSync(activeDataDir)) {
      fs.mkdirSync(activeDataDir, { recursive: true });
    }
    return true;
  } catch {
    const tmpDir = path.join(os.tmpdir(), 'ahmex-data');
    if (activeDataDir !== tmpDir) {
      activeDataDir = tmpDir;
      activeDbFile = path.join(tmpDir, 'ahmex-db.json');
      try {
        if (!fs.existsSync(activeDataDir)) {
          fs.mkdirSync(activeDataDir, { recursive: true });
        }
        return true;
      } catch {
        return false;
      }
    }
    return false;
  }
}

export function loadDb(): DatabaseSchema {
  if (!ensureDbDir()) {
    if (!memoryFallbackDb) memoryFallbackDb = structuredClone(DEFAULT_DB);
    return structuredClone(memoryFallbackDb);
  }
  if (!fs.existsSync(activeDbFile)) {
    saveDb(DEFAULT_DB);
    return structuredClone(DEFAULT_DB);
  }
  try {
    const raw = fs.readFileSync(activeDbFile, 'utf-8');
    const parsed = JSON.parse(raw) as Partial<DatabaseSchema>;
    return {
      users: Array.isArray(parsed.users) ? parsed.users : [],
      reports: Array.isArray(parsed.reports) ? parsed.reports : [],
      assessments: Array.isArray(parsed.assessments) ? parsed.assessments : [],
      academyProgress: parsed.academyProgress && typeof parsed.academyProgress === 'object' ? parsed.academyProgress : {},
      syncLogs: Array.isArray(parsed.syncLogs) ? parsed.syncLogs : [],
      cachedIncidents: Array.isArray(parsed.cachedIncidents) ? parsed.cachedIncidents : [],
      threatIngestionMeta: parsed.threatIngestionMeta,
    };
  } catch {
    return memoryFallbackDb ? structuredClone(memoryFallbackDb) : structuredClone(DEFAULT_DB);
  }
}

export function saveDb(data: DatabaseSchema): void {
  memoryFallbackDb = structuredClone(data);
  if (!ensureDbDir()) return;
  try {
    const tmpFile = `${activeDbFile}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(data, null, 2), 'utf-8');
    fs.renameSync(tmpFile, activeDbFile);
  } catch {
    // Keep in-memory copy alive if filesystem becomes read-only
  }
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  if (typeof storedHash !== 'string') return false;
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  if (!salt || !expectedHex || expectedHex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(expectedHex)) {
    return false;
  }
  try {
    const derived = crypto.scryptSync(password, salt, 64);
    const expected = Buffer.from(expectedHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

export function getDefaultProgress(): AcademyProgressState {
  return {
    completedLessons: [],
    quizAttempts: [],
    phishingCompleted: [],
    points: 0,
    streakDays: 1,
    badges: [],
  };
}

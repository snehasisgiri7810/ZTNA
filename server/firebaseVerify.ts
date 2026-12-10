import fs from 'node:fs';
import path from 'node:path';
import { getApp, getApps, initializeApp } from 'firebase-admin/app';
import { getAuth, type DecodedIdToken } from 'firebase-admin/auth';

let projectId: string | null = null;

function loadProjectId(): string | null {
  if (projectId) return projectId;
  try {
    const cfgPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
    if (!fs.existsSync(cfgPath)) return null;
    const raw = JSON.parse(fs.readFileSync(cfgPath, 'utf8')) as { projectId?: string };
    if (!raw.projectId || raw.projectId === 'remixed-project-id') {
      return null;
    }
    projectId = raw.projectId;
    return projectId;
  } catch {
    return null;
  }
}

export async function verifyFirebaseIdToken(idToken: string): Promise<DecodedIdToken> {
  const pid = loadProjectId();
  if (!pid) {
    throw new Error('Firebase project is not configured.');
  }
  const app = getApps().length ? getApp() : initializeApp({ projectId: pid });
  // Note: verifyIdToken(token) without checkRevoked requires no IAM and works on Starter Tier.
  return getAuth(app).verifyIdToken(idToken);
}

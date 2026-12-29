import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  limit,
  orderBy,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
  writeBatch,
  type Timestamp,
} from 'firebase/firestore';
import { db, handleFirestoreError, OperationType } from './firebase';
import {
  ADMIN_BOOTSTRAP_EMAIL,
  MAX_CONTENT_MASKED_LENGTH,
  MAX_EMAIL_LENGTH,
  MAX_EXPLANATION_LENGTH,
  MAX_FEEDBACK_NOTE_LENGTH,
  MAX_FULL_NAME_LENGTH,
  MAX_KB_CONTENT_LENGTH,
  MAX_KB_SOURCE_LENGTH,
  MAX_KB_TITLE_LENGTH,
  MAX_PHRASES,
  MAX_RECOMMENDATIONS,
  MAX_URLS,
  isValidFirestoreId,
  truncate,
} from './constants';
import type {
  AdminEmailRecord,
  AgentTraceEntry,
  AppLanguage,
  AuditLogRecord,
  FeedbackRecord,
  InvestigationReport,
  KnowledgeDocRecord,
  SignalItem,
  ThemeMode,
  UserProfile,
} from '../types';

function tsToIso(val: unknown): string {
  if (!val) return new Date().toISOString();
  if (typeof val === 'string') return val;
  if (typeof val === 'object' && val !== null && 'toDate' in val && typeof (val as Timestamp).toDate === 'function') {
    return (val as Timestamp).toDate().toISOString();
  }
  return new Date().toISOString();
}

export async function checkIsAdmin(uid: string, email: string | null, emailVerified: boolean): Promise<boolean> {
  if (!emailVerified) return false;
  const normalizedEmail = email ? email.trim().toLowerCase() : '';
  if (normalizedEmail && normalizedEmail === ADMIN_BOOTSTRAP_EMAIL.toLowerCase()) {
    return true;
  }
  try {
    const uidSnap = await getDoc(doc(db, 'admins', uid));
    if (uidSnap.exists()) return true;
  } catch {
    // continue to email allowlist check
  }
  if (normalizedEmail) {
    try {
      const emailSnap = await getDoc(doc(db, 'admin_emails', normalizedEmail));
      if (emailSnap.exists()) return true;
    } catch {
      return false;
    }
  }
  return false;
}

export async function ensureUserProfile(params: {
  uid: string;
  email: string;
  fullName: string;
  emailVerified: boolean;
  preferredTheme: ThemeMode;
  preferredLanguage: AppLanguage;
}): Promise<UserProfile> {
  const path = `users/${params.uid}`;
  try {
    const ref = doc(db, 'users', params.uid);
    const snap = await getDoc(ref);
    const admin = await checkIsAdmin(params.uid, params.email, params.emailVerified);

    if (snap.exists()) {
      const d = snap.data();
      return {
        uid: d.uid,
        fullName: d.fullName,
        email: d.email,
        role: admin ? 'admin' : d.role,
        accountStatus: d.accountStatus,
        preferredTheme: d.preferredTheme,
        preferredLanguage: d.preferredLanguage,
        createdAt: tsToIso(d.createdAt),
        updatedAt: tsToIso(d.updatedAt),
      };
    }

    const payload = {
      uid: params.uid,
      fullName: truncate(params.fullName.trim() || params.email.split('@')[0] || 'User', MAX_FULL_NAME_LENGTH),
      email: truncate(params.email, MAX_EMAIL_LENGTH),
      role: admin ? 'admin' : 'user',
      accountStatus: 'active',
      preferredTheme: params.preferredTheme,
      preferredLanguage: params.preferredLanguage,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    };

    await setDoc(ref, payload);
    const nowIso = new Date().toISOString();
    return {
      uid: payload.uid,
      fullName: payload.fullName,
      email: payload.email,
      role: payload.role as 'user' | 'admin',
      accountStatus: 'active',
      preferredTheme: params.preferredTheme,
      preferredLanguage: params.preferredLanguage,
      createdAt: nowIso,
      updatedAt: nowIso,
    };
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, path);
  }
}

export async function updateUserProfile(
  uid: string,
  updates: { fullName?: string; preferredTheme?: ThemeMode; preferredLanguage?: AppLanguage }
): Promise<void> {
  const path = `users/${uid}`;
  try {
    const body: Record<string, unknown> = { updatedAt: serverTimestamp() };
    if (updates.fullName !== undefined) body.fullName = truncate(updates.fullName.trim(), MAX_FULL_NAME_LENGTH);
    if (updates.preferredTheme !== undefined) body.preferredTheme = updates.preferredTheme;
    if (updates.preferredLanguage !== undefined) body.preferredLanguage = updates.preferredLanguage;
    await updateDoc(doc(db, 'users', uid), body);
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, path);
  }
}

export async function saveScanToFirestore(uid: string, report: InvestigationReport): Promise<void> {
  const safeId = isValidFirestoreId(report.scanId) ? report.scanId : `sn_${Date.now()}`;
  const path = `scans/${safeId}`;
  try {
    const batch = writeBatch(db);
    const scanRef = doc(db, 'scans', safeId);

    batch.set(scanRef, {
      scanId: safeId,
      userId: uid,
      inputType: report.inputType,
      contentMasked: truncate((report.contentMasked ?? '').trim() || '(empty)', MAX_CONTENT_MASKED_LENGTH),
      riskLevel: report.riskLevel,
      score: Math.max(0, Math.min(100, Math.round(report.score))),
      confidence: report.confidence,
      reputationStatus: report.reputationStatus,
      explanation: truncate((report.explanation ?? '').trim() || 'No explanation provided.', MAX_EXPLANATION_LENGTH),
      language: report.language,
      recommendations: (report.recommendations ?? []).slice(0, MAX_RECOMMENDATIONS).map((r) => truncate(String(r), 400)),
      suspiciousPhrases: (report.suspiciousPhrases ?? []).slice(0, MAX_PHRASES).map((p) => truncate(String(p), 160)),
      extractedUrls: (report.extractedUrls ?? []).slice(0, MAX_URLS).map((u) => truncate(String(u), 500)),
      scamDna: report.scamDna ?? {},
      senderAnalysis: report.senderAnalysis ?? {},
      urlAnalysis: (report.urlAnalysis ?? []).slice(0, MAX_URLS),
      ragSources: (report.ragSources ?? []).slice(0, MAX_RECOMMENDATIONS).map((s) => ({
        id: s.id,
        title: truncate(s.title, 200),
        source: truncate(s.source, 160),
        url: truncate(s.url, 400),
        category: s.category,
        excerpt: truncate(s.excerpt, 800),
        relevanceScore: s.relevanceScore,
      })),
      toolStatuses: report.toolStatuses ?? {},
      createdAt: serverTimestamp(),
    });

    (report.signals ?? []).slice(0, 15).forEach((sig, i) => {
      const sigRef = doc(db, 'scans', safeId, 'signals', `sig_${i}`);
      batch.set(sigRef, {
        scanId: safeId,
        category: sig.category,
        evidenceClass: sig.evidenceClass,
        title: truncate((sig.title ?? '').trim() || 'Indicator', 160),
        detail: truncate((sig.detail ?? '').trim() || 'Detected during investigation.', 1000),
        weight: Math.max(0, Math.min(100, Math.round(sig.weight ?? 0))),
        confidence: sig.confidence,
        createdAt: serverTimestamp(),
      });
    });

    (report.agentTrace ?? []).slice(0, 10).forEach((log, i) => {
      const logRef = doc(db, 'scans', safeId, 'agent_logs', `log_${i}`);
      batch.set(logRef, {
        scanId: safeId,
        agentName: truncate((log.agentName ?? '').trim() || 'Agent', 100),
        status: log.status,
        executionTimeMs: Math.max(0, Math.min(120000, Math.round(log.executionTimeMs ?? 0))),
        summary: truncate((log.summary ?? '').trim() || 'Completed.', 800),
        toolsCalled: (log.toolsCalled ?? []).slice(0, 10).map((t) => truncate(String(t), 80)),
        createdAt: serverTimestamp(),
      });
    });

    await batch.commit();
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, path);
  }
}

export async function listUserScans(uid: string, maxItems = 50): Promise<InvestigationReport[]> {
  const path = 'scans';
  try {
    const q = query(
      collection(db, path),
      where('userId', '==', uid),
      orderBy('createdAt', 'desc'),
      limit(maxItems)
    );
    const snap = await getDocs(q);
    return snap.docs.map((d) => mapScanDoc(d.data()));
  } catch (err) {
    // Fallback without orderBy in case composite index is still initializing.
    try {
      const q2 = query(collection(db, path), where('userId', '==', uid), limit(maxItems));
      const snap2 = await getDocs(q2);
      return snap2.docs
        .map((d) => mapScanDoc(d.data()))
        .sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1));
    } catch (innerErr) {
      handleFirestoreError(innerErr, OperationType.LIST, path);
    }
    void err;
  }
}

export async function listScanDetails(scanId: string): Promise<{ signals: SignalItem[]; agentLogs: AgentTraceEntry[] }> {
  try {
    const [sigSnap, logSnap] = await Promise.all([
      getDocs(query(collection(db, 'scans', scanId, 'signals'), limit(30))),
      getDocs(query(collection(db, 'scans', scanId, 'agent_logs'), limit(20))),
    ]);
    const signals: SignalItem[] = sigSnap.docs.map((d) => {
      const x = d.data();
      return {
        id: d.id,
        category: x.category,
        evidenceClass: x.evidenceClass,
        title: x.title,
        detail: x.detail,
        weight: x.weight,
        confidence: x.confidence,
      };
    });
    const agentLogs: AgentTraceEntry[] = logSnap.docs.map((d) => {
      const x = d.data();
      return {
        agentName: x.agentName,
        status: x.status,
        executionTimeMs: x.executionTimeMs,
        summary: x.summary,
        toolsCalled: x.toolsCalled ?? [],
        timestamp: tsToIso(x.createdAt),
      };
    });
    return { signals, agentLogs };
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, `scans/${scanId}`);
  }
}

export async function deleteScanFromFirestore(scanId: string): Promise<void> {
  const path = `scans/${scanId}`;
  try {
    await deleteDoc(doc(db, 'scans', scanId));
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, path);
  }
}

export async function submitFeedbackToFirestore(params: {
  scanId: string;
  userId: string;
  feedbackStatus: 'correct' | 'incorrect' | 'uncertain';
  note?: string;
}): Promise<void> {
  const fbId = `fb_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
  const path = `feedback/${fbId}`;
  try {
    await setDoc(doc(db, 'feedback', fbId), {
      scanId: params.scanId,
      userId: params.userId,
      feedbackStatus: params.feedbackStatus,
      note: truncate((params.note ?? '').trim(), MAX_FEEDBACK_NOTE_LENGTH),
      createdAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, path);
  }
}

// --- Admin operations (strictly guarded by firestore.rules isAdmin()) ---

export async function adminListUsers(): Promise<UserProfile[]> {
  try {
    const snap = await getDocs(query(collection(db, 'users'), limit(100)));
    return snap.docs.map((d) => {
      const x = d.data();
      return {
        uid: x.uid,
        fullName: x.fullName,
        email: x.email,
        role: x.role,
        accountStatus: x.accountStatus,
        preferredTheme: x.preferredTheme,
        preferredLanguage: x.preferredLanguage,
        createdAt: tsToIso(x.createdAt),
        updatedAt: tsToIso(x.updatedAt),
      };
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, 'users');
  }
}

export async function adminSetUserStatus(actorUid: string, targetUid: string, status: 'active' | 'deactivated'): Promise<void> {
  try {
    await updateDoc(doc(db, 'users', targetUid), {
      accountStatus: status,
      updatedAt: serverTimestamp(),
    });
    await writeAuditLog(actorUid, `user_${status}`, 'user', targetUid, `Set account status to ${status}.`);
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `users/${targetUid}`);
  }
}

export async function adminListScans(): Promise<InvestigationReport[]> {
  try {
    const snap = await getDocs(query(collection(db, 'scans'), limit(100)));
    return snap.docs
      .map((d) => mapScanDoc(d.data()))
      .sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1));
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, 'scans');
  }
}

export async function adminListFeedback(): Promise<FeedbackRecord[]> {
  try {
    const snap = await getDocs(query(collection(db, 'feedback'), limit(100)));
    return snap.docs
      .map((d) => {
        const x = d.data();
        return {
          id: d.id,
          scanId: x.scanId,
          userId: x.userId,
          feedbackStatus: x.feedbackStatus,
          note: x.note ?? '',
          createdAt: tsToIso(x.createdAt),
        };
      })
      .sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1));
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, 'feedback');
  }
}

export async function writeAuditLog(
  actorUserId: string,
  action: string,
  targetType: string,
  targetId: string,
  detail?: string
): Promise<void> {
  const id = `aud_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
  try {
    await setDoc(doc(db, 'audit_logs', id), {
      actorUserId,
      action: truncate(action, 120),
      targetType: truncate(targetType, 80),
      targetId: truncate(targetId, 128),
      detail: truncate(detail ?? '', 500),
      createdAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, `audit_logs/${id}`);
  }
}

export async function adminListAuditLogs(): Promise<AuditLogRecord[]> {
  try {
    const snap = await getDocs(query(collection(db, 'audit_logs'), limit(100)));
    return snap.docs
      .map((d) => {
        const x = d.data();
        return {
          id: d.id,
          actorUserId: x.actorUserId,
          action: x.action,
          targetType: x.targetType,
          targetId: x.targetId,
          detail: x.detail ?? '',
          createdAt: tsToIso(x.createdAt),
        };
      })
      .sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1));
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, 'audit_logs');
  }
}

export async function listKnowledgeDocs(): Promise<KnowledgeDocRecord[]> {
  try {
    const snap = await getDocs(query(collection(db, 'knowledge_base'), limit(50)));
    return snap.docs.map((d) => {
      const x = d.data();
      return {
        id: d.id,
        title: x.title,
        source: x.source,
        url: x.url ?? '',
        category: x.category,
        content: x.content,
        updatedAt: tsToIso(x.updatedAt),
      };
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, 'knowledge_base');
  }
}

export async function adminSaveKnowledgeDoc(
  actorUid: string,
  docData: Omit<KnowledgeDocRecord, 'updatedAt'>
): Promise<void> {
  const safeId = isValidFirestoreId(docData.id) ? docData.id : `kb_${Date.now()}`;
  try {
    await setDoc(doc(db, 'knowledge_base', safeId), {
      title: truncate(docData.title.trim(), MAX_KB_TITLE_LENGTH),
      source: truncate(docData.source.trim(), MAX_KB_SOURCE_LENGTH),
      url: truncate((docData.url ?? '').trim(), 400),
      category: docData.category,
      content: truncate(docData.content.trim(), MAX_KB_CONTENT_LENGTH),
      updatedAt: serverTimestamp(),
    });
    await writeAuditLog(actorUid, 'kb_doc_saved', 'knowledge_base', safeId, `Saved "${truncate(docData.title, 80)}"`);
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, `knowledge_base/${safeId}`);
  }
}

export async function adminDeleteKnowledgeDoc(actorUid: string, docId: string): Promise<void> {
  try {
    await deleteDoc(doc(db, 'knowledge_base', docId));
    await writeAuditLog(actorUid, 'kb_doc_deleted', 'knowledge_base', docId, 'Deleted knowledge base document.');
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, `knowledge_base/${docId}`);
  }
}

const ADMIN_EMAIL_REGEX = /^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$/;

export async function adminListAdminEmails(): Promise<AdminEmailRecord[]> {
  try {
    const snap = await getDocs(query(collection(db, 'admin_emails'), limit(100)));
    return snap.docs
      .map((d) => {
        const x = d.data();
        return {
          email: x.email ?? d.id,
          grantedByUid: x.grantedByUid ?? '',
          grantedAt: tsToIso(x.grantedAt),
        };
      })
      .sort((a, b) => a.email.localeCompare(b.email));
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, 'admin_emails');
  }
}

export async function adminAddAdminEmail(actorUid: string, rawEmail: string): Promise<AdminEmailRecord> {
  const email = rawEmail.trim().toLowerCase();
  if (!ADMIN_EMAIL_REGEX.test(email) || email.length > MAX_EMAIL_LENGTH) {
    throw new Error('Please enter a valid email address.');
  }
  try {
    await setDoc(doc(db, 'admin_emails', email), {
      email,
      grantedByUid: actorUid,
      grantedAt: serverTimestamp(),
    });
    await writeAuditLog(actorUid, 'admin_email_added', 'admin_email', email, `Granted admin access to ${email}.`);
    return {
      email,
      grantedByUid: actorUid,
      grantedAt: new Date().toISOString(),
    };
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, `admin_emails/${email}`);
  }
}

export async function adminRemoveAdminEmail(actorUid: string, rawEmail: string): Promise<void> {
  const email = rawEmail.trim().toLowerCase();
  if (email === ADMIN_BOOTSTRAP_EMAIL.toLowerCase()) {
    throw new Error('The primary owner email cannot be removed.');
  }
  try {
    await deleteDoc(doc(db, 'admin_emails', email));
    await writeAuditLog(actorUid, 'admin_email_removed', 'admin_email', email, `Revoked admin access for ${email}.`);
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, `admin_emails/${email}`);
  }
}

function mapScanDoc(x: Record<string, any>): InvestigationReport {
  return {
    scanId: x.scanId,
    userId: x.userId,
    inputType: x.inputType,
    language: x.language ?? 'en',
    contentMasked: x.contentMasked ?? '',
    extractedUrls: x.extractedUrls ?? [],
    urlAnalysis: x.urlAnalysis ?? [],
    senderAnalysis: x.senderAnalysis ?? {
      emails: [],
      claimedOrganizations: [],
      hasFreeMailMismatch: false,
      authenticityStatus: 'unverified',
      explanation: '',
    },
    riskLevel: x.riskLevel,
    score: x.score ?? 0,
    confidence: x.confidence ?? 'medium',
    reputationStatus: x.reputationStatus ?? 'unknown',
    signals: [],
    suspiciousPhrases: x.suspiciousPhrases ?? [],
    scamDna: x.scamDna ?? {
      urgencyManipulation: 0,
      fearAndThreats: 0,
      rewardManipulation: 0,
      authorityImpersonation: 0,
      credentialHarvesting: 0,
      financialPressure: 0,
      emotionalManipulation: 0,
      suspiciousLinkUsage: 0,
    },
    explanation: x.explanation ?? '',
    recommendations: x.recommendations ?? [],
    ragSources: x.ragSources ?? [],
    agentTrace: [],
    toolStatuses: x.toolStatuses ?? {
      gemini: 'unconfigured',
      safeBrowsing: 'unconfigured',
      virusTotal: 'unconfigured',
      mcp: 'active_in_process',
    },
    createdAt: tsToIso(x.createdAt),
  };
}

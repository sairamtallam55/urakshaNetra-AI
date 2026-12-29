# SurakshaNetra AI — Security Specification (Phase 0)

## 1. Data Invariants
1. **Default Deny**: Unmatched Firestore paths deny all reads and writes.
2. **No Self-Assigned Admin**: Users creating `/users/{uid}` MUST set `role == 'user'` and `accountStatus == 'active'`, unless already verified as an admin. Users CANNOT modify `role`, `uid`, `email`, or `createdAt` on update.
3. **PII Isolation**: `/users/{uid}` is strictly readable only by `isOwner(uid)` or `isAdmin()`. Blanket signed-in reads are prohibited.
4. **Scan Ownership & Master Gate**: `/scans/{scanId}` requires `userId == request.auth.uid` on create and restricts `get`, `list`, and `delete` to the owner or an admin. Subcollections `signals` and `agent_logs` verify the parent scan via `get()` (Master Gate).
5. **Strict Server Timestamps**: All `createdAt` and `updatedAt` fields must equal `request.time`.
6. **Immutable Audit Trail**: `/audit_logs/{logId}` can only be created and read by admins, and can NEVER be updated or deleted.
7. **Verified Email Admin Check**: Any email-based admin recognition MUST verify `request.auth.token.email_verified == true`.
8. **Bounded Payloads**: Every string and array field has explicit `.size()` bounds and ID path segments pass `isValidId()`.

## 2. Adversarial Test Payloads ("Dirty Dozen")
1. Self-promotion on user create: `{ uid: "u1", role: "admin", ... }` → DENIED.
2. Role mutation on user update: `{ role: "admin", updatedAt: serverTimestamp }` → DENIED.
3. Cross-user profile read (PII leak): user `u2` reading `/users/u1` → DENIED.
4. Shadow field injection on user create: `{ ..., isVerified: true }` → DENIED.
5. Email spoofing for admin access: `email == "sairamtallam55@gmail.com"` with `email_verified == false` → DENIED.
6. Unscoped scan list query without `userId == uid`: → DENIED.
7. Forged scan owner on create: `{ userId: "victimUid", ... }` → DENIED.
8. Oversized ID poisoning: scanId with 200 chars or invalid characters (`$!`) → DENIED.
9. Value poisoning on scan score: `{ score: 999 }` or `{ score: "high" }` → DENIED.
10. Orphan signal creation on non-existent or another user's scan → DENIED.
11. Audit log tampering/deletion by normal user or admin → DENIED.
12. Fake client timestamp (`createdAt: new Date(0)`) → DENIED.

# ZeroGate Phase 1 Security Specification (Payload-First TDD)

## 1. Data Invariants
1. A `/users/{userId}` profile document must only be created by the matching authenticated user (`uid == request.auth.uid`), with `email_verified == true`, default `role == 'contractor'` (never self-assigned `admin`), and `approvalStatus == 'pending'`.
2. Users cannot escalate their own `role` or `approvalStatus`; only a verified `isAdmin()` may modify `role` or `approvalStatus`.
3. `/admins/{userId}` documents can only be read or modified by an existing verified `isAdmin()`; non-admin users cannot list, read, or create admin markers.
4. `/ztSessions/{sessionId}` records must strictly belong to `request.auth.uid`, enforce bounded `authMethods` list size (`<= 5`), and lock terminal states (`revoked`, `expired`) against non-admin resurrection.
5. `/auditEvents/{eventId}` records are strictly append-only (no `update` or `delete` by non-admins, and no tampering with `hash` or `createdAt`), and `list` queries are restricted to `resource.data.uid == request.auth.uid || isAdmin()`.
6. All timestamps (`createdAt`, `updatedAt`) must equal `request.time`.

## 2. The "Dirty Dozen" Malicious Payloads
1. **Unauthenticated Profile Read**: Anonymous client attempts `get /users/u1` -> `PERMISSION_DENIED`.
2. **Self-Assigned Admin Role on Signup**: Authenticated non-admin attempts `create /users/uid` with `role: "admin"` -> `PERMISSION_DENIED`.
3. **Self-Approved Account on Signup**: Authenticated non-admin attempts `create /users/uid` with `approvalStatus: "approved"` -> `PERMISSION_DENIED`.
4. **Shadow Field Injection on Profile Update**: Owner attempts `update /users/uid` adding ghost key `isSuperAdmin: true` -> `PERMISSION_DENIED`.
5. **Privilege Escalation on Profile Update**: Owner attempts `update /users/uid` changing `role` from `"contractor"` to `"admin"` -> `PERMISSION_DENIED`.
6. **Email Spoofing**: Unverified token (`email: "asisgiri25@gmail.com"`, `email_verified: false`) attempts admin write -> `PERMISSION_DENIED`.
7. **PII Cross-User Read**: Authenticated Employee A attempts `get /users/employeeB` -> `PERMISSION_DENIED`.
8. **Blanket List Scraping**: Authenticated non-admin attempts `list /users` without owning or admin status -> `PERMISSION_DENIED`.
9. **ID Poisoning**: Authenticated user attempts `create /ztSessions/<200-char-invalid-id!>` -> `PERMISSION_DENIED`.
10. **Resurrecting Revoked Session**: User attempts `update /ztSessions/s1` changing `status` from `"revoked"` back to `"active"` -> `PERMISSION_DENIED`.
11. **Backdated Audit Log Timestamp**: User attempts `create /auditEvents/e1` with `createdAt: "2020-01-01T00:00:00Z"` instead of `request.time` -> `PERMISSION_DENIED`.
12. **Audit Trail Tampering**: Authenticated user attempts `update` or `delete` on `/auditEvents/e1` -> `PERMISSION_DENIED`.

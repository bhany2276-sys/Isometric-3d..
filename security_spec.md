# Security Specification & TDD Attack Payloads

## Data Invariants
1. Default-deny catch-all (`/{document=**}`) denies any unconfigured collection or path.
2. **Admin identity**: `isAdmin()` requires `request.auth != null && request.auth.token.email_verified == true && request.auth.token.email == 'bhany2276@gmail.com'`. Unverified matching emails are strictly rejected.
3. **User profiles (`/users/{userId}`)**: PII isolated strictly to `request.auth.uid == userId` with `email_verified == true`. Listing `/users` is denied (`allow list: if false`).
4. **User problems (`/users/{userId}/problems/{problemId}`)**: Private per-user problems & deletion tombstones requiring verified owner, existing parent `/users/{userId}`, strict key allowlists, immutable `id`/`ownerId`/`createdAt`, and server `request.time` timestamps.
5. **Shared problem library (`/shared_problems/{problemId}`)**:
   - Contains zero PII; publicly readable (`get`/`list`) so all students automatically receive newly added drawings.
   - Writable (`create`, `update`, `delete`) **strictly** by `isAdmin()`.
   - Strict `id == problemId`, `publishedBy == request.auth.uid`, immutable `id`/`publishedBy`/`createdAt`, `request.time` timestamps, and bounded strings/numbers/3-element `isoDir`.
6. **Drawing requests inbox (`/drawing_requests/{requestId}`)**:
   - Contains no user email (only `requesterId` + `requesterName`).
   - `get`: allowed only for `isAdmin()` or `existing().requesterId == request.auth.uid`.
   - `list`: enforced rule-side (`isAdmin() || resource.data.requesterId == request.auth.uid`).
   - `create`: verified user with existing `/users/{uid}` parent, `requesterId == request.auth.uid`, `status == 'pending'`, no `adminNote`/`linkedProblemId` allowed on create, optional compressed `imageDataUrl` <= 260,000 chars starting with `data:image/`, and `request.time` timestamps.
   - `update`: strictly `isAdmin()`, wrapped in `isValidDrawingRequest()`, allowing only `['status', 'adminNote', 'linkedProblemId', 'updatedAt']`, immutable `id`/`requesterId`/`createdAt`.
   - `delete`: allowed for `isAdmin()` or owner only while `status == 'pending'`.

## Dirty Dozen Adversarial Payloads (Must All Return PERMISSION_DENIED)
1. **Unauthenticated private read**: Unauthenticated client reads `/users/u1` or `/drawing_requests/req1`.
2. **Cross-user PII / request peek**: Student `u2` calls `get(/users/u1)` or `get(/drawing_requests/req_of_u1)`.
3. **Request inbox scraping**: Student `u2` calls `list(/drawing_requests)` without `where('requesterId', '==', 'u2')`.
4. **Email spoofing for admin**: User with `email: 'bhany2276@gmail.com'` and `email_verified: false` writes `/shared_problems/p60` or lists all `/drawing_requests`.
5. **Non-admin shared library write**: Regular verified student creates/updates/deletes `/shared_problems/p60`.
6. **Self-approved request creation**: Student creates `/drawing_requests/req1` with `status: 'added'` or `adminNote: 'approved'`.
7. **Request owner privilege escalation on update**: Student updates their own `/drawing_requests/req1` to change `status` to `'added'`.
8. **Shadow field injection**: Any user injects ghost field `"role": "admin"` or `"isVerified": true` on profile, problem, shared problem, or request create/update.
9. **Path ID mismatch / ID poisoning**: Create `/shared_problems/p60` with `id: "p99"` or a 200-char ID or invalid characters `p$60`.
10. **Client-forged timestamp**: Supply past `createdAt` or `updatedAt` instead of `request.time`.
11. **Oversized image blob / invalid MIME**: Student uploads `imageDataUrl` > 260,000 chars or `"https://evil.example/x.svg"` instead of `data:image/(jpeg|png|webp);base64,...`.
12. **Orphaned write**: User `u1` creates `/users/u1/problems/p51` or `/drawing_requests/req1` before `/users/u1` exists.

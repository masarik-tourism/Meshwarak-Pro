# Security Specification — Meshwarak Pro

## 1. Data Invariants
1. Every driver profile (`/users/{userId}`) belongs strictly to `userId == request.auth.uid` with `email_verified == true`, and `ownerId` is immutable after creation.
2. Every trip (`/users/{userId}/trips/{tripId}`), fuel log (`/users/{userId}/fuelLogs/{fuelId}`), watchlist alert (`/users/{userId}/watchlist/{watchId}`), receipt, booking, and maintenance log (`/users/{userId}/maintenanceLogs/{maintId}`) cannot exist without a valid parent `/users/{userId}` document and matching `ownerId == userId == request.auth.uid`.
3. Every document ID (`userId`, `tripId`, `fuelId`, `watchId`, `maintId`, `configId`) must match `^[a-zA-Z0-9_\-]+$` and be at most 128 characters.
4. Every string field enforces strict `.size()` bounds, arrays enforce `.size()` and element type checks, and every document enforces strict `hasAll` / `hasOnly` key allowlists to block shadow/ghost fields.
5. Temporal integrity: `createdAt` and `updatedAt` must equal `request.time`, and `createdAt` and `ownerId` are immutable on updates.
6. Only the verified General Managers (`angel.science0@gmail.com` or `sabeeluk.lilssafar@gmail.com` with `email_verified == true` or `/admins/{uid}`) may write to `/appConfig/{configId}`.

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Unauthenticated Write**: Creating `/users/u1` without `request.auth` -> `PERMISSION_DENIED`.
2. **Unverified Email Spoof**: Creating `/appConfig/global` with `email: "angel.science0@gmail.com"` and `email_verified: false` -> `PERMISSION_DENIED`.
3. **Cross-User Identity Spoofing**: User `u1` creating `/users/u2` or `/users/u1` with `ownerId: "u2"` -> `PERMISSION_DENIED`.
4. **Cross-User PII Read**: User `u1` attempting `get` on `/users/u2` -> `PERMISSION_DENIED`.
5. **Blanket Users List Scrape**: User `u1` (non-admin) attempting `list` on `/users` -> `PERMISSION_DENIED`.
6. **Shadow / Ghost Field Injection**: Creating `/users/u1/trips/t1` with extra key `isAdmin: true` or `isVerified: true` -> `PERMISSION_DENIED`.
7. **Orphan Subcollection Write**: Creating `/users/u1/trips/t1` when `/users/u1` does not exist -> `PERMISSION_DENIED`.
8. **ID Poisoning**: Creating `/users/u1/trips/bad..id!!` or a 500-char ID -> `PERMISSION_DENIED`.
9. **Resource / String Poisoning**: Writing a 5,000-character `routeNote` or `destination` -> `PERMISSION_DENIED`.
10. **Immutable Field Tampering**: Updating `ownerId` or `createdAt` on an existing trip or fuel log -> `PERMISSION_DENIED`.
11. **Client-Forged Timestamp**: Setting `createdAt` or `updatedAt` to a client timestamp instead of `request.time` -> `PERMISSION_DENIED`.
12. **Privilege Escalation on Global Config**: Regular driver `u1` attempting to modify `/appConfig/global` -> `PERMISSION_DENIED`.

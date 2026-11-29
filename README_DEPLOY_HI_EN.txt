JS CONVENT SCHOOL ERP — SINGLE CONSOLIDATED CLOUDFLARE PACKAGE

WHAT THIS PACKAGE CONTAINS
- The complete current JS Convent School ERP interface carried forward from V6.
- Cloudflare Worker API and D1 schema/migration.
- Cloud Admin setup/login with PBKDF2 PIN hashing and signed 8-hour sessions.
- Admin full dataset read/write sync.
- Parent/Family login by registered mobile + family PIN; one mobile can see all linked active children.
- Staff login by registered mobile + staff PIN.
- Parent data is filtered to linked children/family; staff data is filtered to their own account, work and assigned classes.
- Parent leave requests and Staff CW/HW + leave requests are submitted through authenticated role-limited API writes.
- Active sessions refresh cloud data approximately every 20 seconds when the user is not editing a form.
- Legacy offline PIN hashes are migrated to PBKDF2 on first successful online login.
- Existing school backup import control is available on the cloud login screen.
- Existing offline file:// preview remains available.

IMPORTANT BEFORE REAL SCHOOL USE
This is the consolidated application/source package, not a deployment performed on your Cloudflare account. Cloudflare D1 creation, binding and deployment still require your account action. Do not upload real children's personal data until the deployment smoke tests below pass.

DEPLOYMENT (COMPUTER REQUIRED)
1. Extract this ZIP.
2. Cloudflare Dashboard → Workers & Pages → D1 SQL Database → Create database.
   Name: js-convent-school-erp
3. Copy the D1 database ID into wrangler.toml, replacing REPLACE_WITH_YOUR_D1_DATABASE_ID.
4. Install Node.js 20 or newer, then in this extracted folder run:
   npm install
   npx wrangler d1 migrations apply js-convent-school-erp --remote
5. Set the session signing secret:
   npx wrangler secret put SESSION_SECRET
   Use a random secret with at least 32 characters.
6. Optional local API/app test:
   npm run test:smoke
7. Deploy:
   npx wrangler deploy
8. Open the Worker URL. Create Cloud Admin username/PIN.
9. Before importing, take a fresh backup from the current offline ERP. On the login screen, choose the JSON backup file. The page reloads after import.
10. Log in as Admin. When asked, confirm the first upload only if this is the correct school backup.
11. Verify /api/health shows database connected. Then test one Parent login and one Staff login using test accounts.

ROLE AND DATA NOTES
- Parent: mobile number + Family PIN. Linked children appear under one family login. Parent can submit leave requests; cannot approve or alter school records.
- Staff: mobile number + Staff PIN. Staff can upload CW/HW only for assigned classes/subjects and submit own leave requests.
- Admin: full access to school dataset and approvals.
- Parent/Staff legacy PINs are upgraded to PBKDF2 when they first log in successfully. If a PIN was changed after the first online login, the user must use the new PIN; the admin's next sync invalidates the old server credential when it detects the PIN hash change.
- CW/HW attachments are currently stored in the JSON dataset. For very large or frequent files, move attachments to Cloudflare R2 before broad production use. The API rejects a dataset payload above approximately 1.8 MB to avoid D1 row-size failures.
- This package does not create your Cloudflare resources or deploy itself. Never share Admin PIN or SESSION_SECRET.

DATA SAFETY
- The source V6 file and the uploaded 2026-11-29 demo backup are not overwritten.
- First upload to an empty D1 database is separate from subsequent sync. Do not choose upload if the browser data is not the intended school dataset.
- Keep dated JSON backups outside Cloudflare as well.

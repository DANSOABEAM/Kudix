# KUDIX MICRO BANKING: Phase 1 Architecture

Status: **approved by the owner on 2026-12-26**, including decisions D1-D5.
Companion documents: [02_FINANCIAL_POLICIES.md](02_FINANCIAL_POLICIES.md), [03_DATABASE_PLAN.md](03_DATABASE_PLAN.md), [PROGRESS.md](PROGRESS.md).

## 1. Environment findings

| Item | Found on this machine | Consequence |
|---|---|---|
| PHP | 8.2.12 | Meets the specification. |
| Database | MariaDB 10.4.32 (XAMPP default) | **Not MySQL 8.** See decision D1. |
| `bcmath`, `openssl`, `pdo_mysql`, `curl`, `fileinfo`, `mbstring` | Enabled | Exact money arithmetic, secret encryption, uploads and provider calls are covered. |
| `gd` | Not enabled | Optional since 2026-12-27. With it, uploaded pictures are redrawn and small copies are made; without it, they are cleaned part by part. Enable `extension=gd` in `php.ini`. |
| Project folder | Inside `htdocs` | Secrets and uploads must live elsewhere (section 5). |
| KUDIX logo | Not in the project folder | The original PNG or SVG is needed before Phase 3. |

## 2. Design decisions to approve

**D1. Database compatibility.** `database.sql` will use only features that behave the same on MySQL 8.0.16+ and MariaDB 10.4+. It will use the `utf8mb4_unicode_ci` collation and avoid `SKIP LOCKED` and MySQL-only JSON functions. It can then be developed on this XAMPP, but must also be tested on real MySQL 8 before production.

**D2. Repeated code without drift.** The one-file-per-page rule means connection, session, permission and posting code is copied into every page. The risk is that one copy differs from the others. Three controls address it:

- Each shared block sits between versioned markers such as `KUDIX:CORE v1.0 START/END` and is identical in every page.
- A command-line developer check compares every copy and fails if any differs. It is not part of the application.
- The database enforces the most important rules itself (D3), so a faulty page cannot corrupt the ledger.

**D3. Database-enforced invariants.** Triggers and constraints will reject:

- posting a journal whose debits and credits differ;
- changing or deleting a posted journal, posted transaction or audit event;
- linking a record of one tenant to a record of another tenant.

The hosting account must therefore allow `CREATE TRIGGER`. Some cheap shared hosts do not.

**D4. Phase order.** Two dependencies in the specification's phase order need a small adjustment:

| Problem | Proposal |
|---|---|
| Phase 6 deposits must post balanced journals, but accounting is Phase 10. | Create each tenant's starter chart of accounts and mappings in Phase 5, and include the posting block from Phase 6. Phase 10 keeps the accounting screens, reconciliation, period closing and statements. |
| Phase 6 cash deposits need a till, but tellers are Phase 9. | Deliver basic till opening and closing in Phase 6. Phase 9 adds vault transfers, exceptions, supervisor review and agents. |

**D5. PDF export.** Reports will use print-optimised pages (Save as PDF in the browser) and CSV files that open in Excel. This needs no PHP library. Server-generated PDFs, for example to email statements, would need one approved library.

## 3. System overview

```mermaid
flowchart LR
  SA[Platform staff] --> P1[super_admin/]
  ST[Tenant staff, collectors, agents] --> P2[tenant/]
  PR[Payment and SMS providers] --> P4[webhooks/]
  CR[Task scheduler] --> P5[jobs/ - command line only]
  P1 & P2 & P4 & P5 --> DB[(MySQL / MariaDB)]
  P1 & P2 --> FS[Private uploads, outside web root]
  CFG[Private configuration, outside web root] -.-> P1 & P2 & P4 & P5
```

Folders added to the specification's suggested structure:

- `webhooks/`: one file per provider callback.
- `jobs/`: scheduled end-of-day, message and subscription tasks; refuses web requests.
- `download.php` in each portal: serves private files after an authorization check.

## 4. Tenant isolation

Model: one shared database, with `tenant_id` on every tenant-owned table.

| Layer | Control |
|---|---|
| Sign-in | Staff enter institution code, username and password. The code selects the tenant; the server stores `tenant_id` in the session. |
| Request | `tenant_id` is read only from the session. Any `tenant_id` sent by a browser is ignored. |
| Query | Every statement filters by `tenant_id`; branch-limited users are also filtered by their permitted branches. |
| Database | Composite foreign keys, such as `(tenant_id, customer_id)` to `customers (tenant_id, id)`, make cross-tenant links impossible. |
| Files | Stored under a tenant folder with random names; served only by `download.php`. |
| Jobs and webhooks | Process one tenant at a time. A webhook's tenant comes from the stored payment record or provider configuration, never from the payload alone. |
| Failure | A record in another tenant returns "not found", so its existence is not revealed. |

**Support access.** Platform staff have no default access to tenant financial data. A grant needs a reason, tenant approval, a scope and an expiry time. It is read-only, shown as a banner to the tenant, and every page view is audited.

## 5. Security boundaries

**Private folder** (proposed): `W:\xamp\kudix_private\`, outside `htdocs`, containing:

- `kudix.json`: database credentials, application encryption key and environment name;
- `uploads\`: tenant-separated documents;
- `logs\`: detailed error logs.

Each page looks beside `htdocs`, unless the `KUDIX_PRIVATE` server variable names another folder. The application will use its own database user with limited privileges, not `root`.

| Threat | Control |
|---|---|
| SQL injection | PDO prepared statements with emulation off; sort columns chosen from fixed lists. |
| Cross-site scripting | Escaping at output; Content-Security-Policy with nonces; libraries hosted locally. |
| Request forgery | Per-session token on every POST; SameSite cookies. |
| Record-ID tampering | Tenant, branch and permission checks on every request, not only on page load. |
| Session theft or fixation | New session ID at login; HttpOnly and Secure cookies; idle and absolute timeouts; server-side session list that can be revoked. |
| Password guessing | Limits per account and per IP address, temporary lockout, login history. |
| Malicious uploads | Type checked from content, size limit, random name, image re-encoding, storage outside the web root. |
| Leaked integration secrets | AES-256-GCM encryption; only the last four characters are shown after saving. |
| Double submission | Idempotency key with a unique database constraint on every financial action. |
| Overspending by simultaneous requests | Row locks taken in a fixed order, including susu accounts, collectors' cash, agent wallets and loans (see 02, section 2). |
| Insider fraud | Maker-checker, approval limits, immutable postings, append-only audit events. |

Customers have no access (the owner's decision of 2026-12-29). The two portals use separate user tables and session cookies. A session in one is never valid in another.

## 6. Roles

System roles are templates copied to each tenant, which can edit them or add its own. Permissions follow `module.action`, for example `savings.withdraw.approve`. Each role assignment has a scope: own records, assigned branches or whole institution.

| Role | Main purpose | Default scope |
|---|---|---|
| Super Admin / Platform Support / Platform Billing | Tenants, plans, billing, tickets | Platform only |
| Tenant Administrator | Configuration, staff, roles; **no posting rights by default** | Institution |
| Operations Manager | Approvals and oversight | Institution |
| Branch Manager | Branch approvals and performance | Branch |
| Accountant | Chart of accounts, journals, periods, statements | Institution |
| Officer | Vault and till funding | Branch |
| Teller | Deposits and withdrawals within limits | Own till |
| Loan Officer | Applications, assessment, follow-up | Assigned customers |
| Credit Manager | Loan approval and restructuring | Institution |
| Field Officer | Susu collections and remittance | Own route |
| Customer Service | Registration, enquiries | Branch |
| Agent | Permitted agency services | Own wallet |
| Auditor | Read-only access, including audit events | Institution |

**Separation of duties**, enforced regardless of role:

- Nobody approves an action they created.
- Nobody approves a transaction on their own account or loan.
- Nobody changes their own roles, branches or account status, or edits a role they hold.
- *Control* permissions (settings, branches, staff, roles, audit, support access, integrations) can be granted only by someone who holds them. Other permissions can be granted by an administrator who does not hold them; otherwise a Tenant Administrator, who has no posting rights, could never appoint a teller. This replaces the stricter Phase 1 wording and was approved on 2026-12-26.
- Someone limited to certain branches manages only staff who work entirely in those branches, and cannot change roles or settings.
- The last active tenant administrator with whole-institution reach cannot be removed.

Small institutions may have too few staff for full separation; the limited self-approval setting (Q9) covers this. It never covers opening an account or reviewing KYC, which always need a second person.

## 7. User journeys

1. **Onboard a tenant.** Super Admin creates the institution, plan and trial. The system creates its settings, head-office branch, roles, starter chart of accounts and an administrator invitation. The administrator sets a password through a single-use link.
2. **Register a customer.** Staff capture details; the system checks for duplicates by phone, ID number, and name with date of birth. Documents are uploaded, a second person reviews KYC, and the customer becomes active.
3. **Cash deposit.** Teller opens a till, finds the account and enters the amount. The system validates and posts the transaction and journal together, then issues a receipt.
4. **Cash withdrawal.** As above, with balance, limit and signing-rule checks. Amounts over the limit wait for approval and are revalidated when approved.
5. **Susu day.** Collector opens the route sheet, records collections and issues receipts, then remits cash to a teller. Any difference is recorded as a shortage or overage.
6. **Loan.** Application, assessment, approval stages, acceptance, disbursement, schedule, repayments, then closure or recovery.
7. **End of day.** The cash of every till is confirmed and the tills are closed (with the three roles, empty tills close by themselves here), accruals and arrears are updated, sub-ledgers are checked against the general ledger, and the business date advances.
8. **Correct a mistake.** Staff request a reversal with a reason. An approver confirms it, a linked counter-entry is posted, and the original remains.

## 8. Module map

| Module | Depends on | Phase |
|---|---|---|
| Authentication, permissions, audit, uploads | Database | 3 |
| Tenants, plans, subscriptions, platform billing | Authentication | 4 |
| Branches, staff, roles, starter chart of accounts | Tenants | 5 |
| Customers, KYC, savings, posting block, basic tills | Tenant administration | 6 |
| Susu and field collection | Savings, tills | 7 |
| Lending | Customers, savings, posting block | 8 |
| Advanced cash management, agents | Tills, posting block | 9 |
| Accounting screens, closing, statements | All posting modules | 10 |
| Fixed deposits, expenses, notifications | Accounting | 11 |
| Provider integrations | Payments, notifications | 12 |
| Reports, exports (the customer portal was removed on 2026-12-29) | All operational modules | 13 |
| Quality and security testing | Everything | 14 |
| Production readiness | Approved Phase 14 | 15 |

## 9. Interface direction

- The top bar has a white row with the logo and the account menu, and a deep purple row with the menu, with a dropdown for each area. On phones it becomes a drawer. This replaced the side menu on 2026-12-26, at the owner's request.
- White and light-grey work surfaces, and mint green for primary actions only.
- Green, amber and red are reserved for status, always with a text label.
- Amounts are right-aligned with equal-width digits; financial confirmations restate customer, account and amount.
- Bootstrap, Font Awesome, Chart.js and fonts are served from `assets/`, so the system works without external networks.
- Motion respects `prefers-reduced-motion` and never delays a financial action. A slow page shows its outline; a form shows a spinner on its button, keeps what was typed and is sent once. Money figures are not animated.
- `assets/images/logo.png` is the owner's official logo, taken from the project PDF. Only the white margin was removed and the white background made transparent; shape, colours and proportions are unchanged. It must stand on a white or very light surface, because it is dark purple. `icon-48.png` and `icon-192.png` are the K from the same picture, for browser tabs.
- The institution's own logo and the KUDIX logo stand side by side on the dashboard, in the footer, and on every receipt, certificate, agreement, statement and report, printed or as Excel file. This was decided by the owner on 2026-12-27; before, receipts showed only the institution's logo. CSV files cannot hold pictures.
- Pages are plain and compact: flat buttons, underlined tabs, and a status as a coloured dot with its word. The top bar stays in view while the page scrolls.
- Figure cards have a coloured left edge, an icon and a short note, and come from one function, `figure_cards()`. Panels are white with a very light shadow. Dashboards show a chart beside a side panel, then paired panels.
- Charts use Chart.js 4.6.4 (`assets/vendor/chartjs`, MIT licence) through `assets/js/charts.js`. Every chart draws live records only, has the same figures as a table, and uses colours checked for colour-blind readers: mint green, dark green, orange and a dark line.
- Dropdown menus have a see-through background, a thin border and no shadow. The background is solid when the visitor's device asks for less transparency. Page changes fade through the browser's own page transition; browsers without it simply change page. A plain line under the top bar shows only while something is loading.
- A customer is always shown with a round picture, from `who()` or `customer_face()`: the photo, or initials when there is none or the person may not see it. Lists use a 96-pixel copy that the browser may keep for 10 minutes; the full photo is never kept.
- The top bar search (`search.php`) applies the permission, branch and own-record limits of each kind of record. Tables of four or more rows with `data-find` get a search box in the page.
- Live pages ask `pulse.php` for one short mark, the fingerprint of the newest audit record, every 5 to 30 seconds. Only when it changes, and otherwise once a minute, do they load the page again and replace the parts marked `data-live`. They stop while the browser tab is hidden. These requests never extend a session and never use up a message meant for the person.
- Excel files are read and written by the `SPREADSHEET` block, without extra PHP extensions. Formulas are never run, files with document types or passwords are refused, and an imported file is held outside the web root until the person confirms; forgotten files older than a day are removed at the next import.
- The typeface is Onest (SIL Open Font License), because it has the letters ɛ and ɔ.

## 10. Limits of this software

KUDIX will provide configurable controls and reports. It does not make an institution licensed or compliant. Legal, accounting, security and Bank of Ghana reviews are required before live funds are handled. Mobile money, bank and SMS services need provider contracts and credentials.

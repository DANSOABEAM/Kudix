# KUDIX Progress Ledger

- **Current phase:** 11 to 14 are finished and wait for the owner's approval. Phase 15 has not been started.
- **Schema version:** 1.7.9 (changed on 2027-01-01; see `03_DATABASE_PLAN.md`). The practice copy on this computer is 1.7.9 too
- **Last updated:** 2027-01-01

## Phases

| Phase | Status |
|---|---|
| 1. Discovery and architecture | Approved 2026-12-26 (D1-D5, and Q1-Q7 with their defaults) |
| 2. Database | Approved 2026-12-26; since tested on MySQL 8 |
| 3. Core security | Approved 2026-12-26 |
| 4. SaaS portal | Approved 2026-12-26; plans stay inactive until Q17 (prices and limits) is entered |
| 5. Tenant administration | Approved 2026-12-26, with the permission rule in `01_ARCHITECTURE.md` section 6 and Q8-Q10 defaults |
| 6. Customers and savings | Approved 2026-12-26 |
| 7. Susu and field collection | Approved 2026-12-26, with Q11-Q13 defaults |
| 8. Lending | Approved 2026-12-26 |
| 9. Teller, cash and agency banking | Approved 2026-12-26 |
| 10. Accounting | Approved 2026-12-27, with the redesign, customer pictures, search, live figures and Excel import. Q14 answered: provisioning percentages stay blank until each institution enters its own |
| 11. Fixed deposits, expenses, notices | Finished 2026-12-27, waits for approval. Q15 default used |
| 12. Provider integrations | Finished, waits for approval. Not yet tried with a real provider: that needs the owner's accounts |
| 13. Reports and customer portal | Finished, waits for approval. Q16 (regulatory reports) is open |
| 14. Quality and security testing | Finished, waits for approval |
| 15. Production readiness | Not started; needs the owner's approval |

## Review before Phase 15 (2026-12-27)

The owner asked for a review of the whole system, and could not find: adding and editing customers, loan applications, credit officers with PAR, approving waiting requests and loan repayments, and accounting. Most of these existed but were hidden by the signed-in role (Teller) or by the plan (Starter has no accounting).

| Added | Where |
|---|---|
| Credit officers with PAR 1, 30 and 90, and a recovery list for each | `tenant/credit_officers.php` |
| Accounting overview | `tenant/accounting.php` |
| Find a task: where each job is and who does it | `tenant/guide.php` |
| Rules and reminders: reminder days, public holidays, agreement wording | `tenant/rules.php` |
| Printed loan agreement | `tenant/loan_agreement.php` |
| General Manager role with every permission; nobody has it until it is given | `database/database.sql`, `tools/upgrade_database.php` |
| Who must decide each request, with **Approve or reject**, on the dashboard, counter, repayments and records | Approval pages |
| Buttons to add and edit customers and start applications; customer search when starting an application or account | Customer, loan and savings pages |
| Limits for each branch, interest on the lowest balance, reminders, guarantors on the customer's page | `branches.php`, `savings_products.php`, `day_close.php`, `customer.php` |

No table changed. Tests: `tests/everyday_test.php`, and additions to `loans_test.php`.

Recommended but **not done**: approval rules by amount with several approvers; a QR code for two-factor setup; subscription reminders by email; signature pictures; PDF files made by the server; stored totals for closed months; reversing a write-off.

## New look and public front page (2026-12-27)

The owner asked for a front end in the style of https://zigloilimited.com/ and a comparison with Zigloi's functions. The design is KUDIX's own: same mood (dark header, contour lines, gold and purple, slanted shapes, movement), but no picture, text, logo or code of theirs.

| Changed | Where |
|---|---|
| Public front page: a tour of seven real screens, the path of a loan, who uses the system, sign-in for the three portals. It uses no database. | `index.php`, `assets/images/screens/` |
| Dark header band with a trail of links, gold **New** button, dark see-through menus, small quick-action buttons, purple figure band, footer with every permitted page | `tools/blocks/LAYOUT.php`, `assets/css/kudix.css`, `assets/js/kudix.js` |
| New sign-in pages | All three portals |
| Numbered steps on a loan application | `tenant/loan_application.php` |
| **Field monitor**: collectors and agents at work today, cash they hold, latest entries, busiest agents | `tenant/field_monitor.php` |

The screen pictures show a practice institution with made-up names. Movement is off for people whose device asks for less movement, and it never delays a button. No table and no banking rule changed.

Afterwards, at the owner's request, every button became smaller and plain: 30 pixels high instead of 36, 25 in tables, and a simple colour change instead of a moving fill.

Dropdown menus and the search results have no background colour, border or shadow, also at the owner's request. What lies behind them is blurred and dimmed so that the text stays readable.

### Compared with what Zigloi lists publicly

Read on 2026-12-26 from https://zigloilimited.com/, https://zigloilimited.com/products and https://zigloi.com/. Their system itself was not opened, so this compares lists, not quality.

| Listed by Zigloi | KUDIX |
|---|---|
| Customers, accounts, deposits, withdrawals, fixed deposits, approvals, users | Yes |
| Individual, business and group customers and loans, interest methods | Yes |
| Live monitoring of field staff, top five agents | Yes, new: Field monitor |
| Agency: new customers, deposits, withdrawals, repayments | Deposits, withdrawals, repayments and susu, in the phone's browser. Agents do not register customers; field officers do. No app and no work without internet |
| Withdrawal at an agent with a code sent to the customer | An approver decides instead; a code needs a working SMS provider |
| Mobile money, SMS alerts, USSD balance, payments, statement | Built; not yet tried with real providers |
| Management reports | Yes |
| Bank of Ghana ORASS returns | **No.** Needs the official layouts and the owner's answer to Q16 |
| Credit reference data | **No.** Needs the bureau's file layout and an agreement |
| Loans repaid through the Controller's payroll | **No.** Needs the Controller's file layout |
| Airtime | **No.** Needs an airtime provider |

## SMS settings and SMS everywhere (2026-12-27)

The owner asked for SMS wherever it is useful, simple settings (API key, URL, sender ID) for the administrator, and centred cards on the operations dashboard.

| Added or changed | Where |
|---|---|
| SMS settings: three fields, a test that switches SMS on, tick boxes for all messages, what is waiting | `tenant/sms_settings.php`, in the menu under the name and under Administration |
| The call is worked out from the address: complete links, Arkesel, mNotify, Hubtel, or JSON with a bearer key | `tools/blocks/PROVIDERS.php` |
| New messages: registered, approved, savings and susu account opened, loan fully paid, receipt cancelled | `tools/blocks/NOTIFY.php` and the pages where they happen |
| SMS reminders to late customers, one or all, recorded as follow-ups | `tenant/credit_officers.php` |
| SMS to one customer; agreement to SMS when a customer is added or imported | `tenant/customer.php`, `customer_add.php`, `customer_import.php` |
| Bell notices to staff phones, off until chosen | `notify_user` in `NOTIFY.php` |
| One sending routine for the job and the **Send waiting SMS now** button | `tools/blocks/OUTBOX.php`, `jobs/messages.php` |
| Five or more dashboard cards: a last row that is not full is centred | `assets/css/kudix.css` |

No table changed. SMS is offered to institutions from the start in a new installation. Customers still get SMS only after they agreed. Tests: `tests/sms_test.php`, against a stand-in provider; no real SMS has been sent.

## Compact pages and the assistant (2026-12-27)

The owner found that items take too much space, and asked for a small chat window on every page in place of a list of questions, answering by role.

| Added or changed | Where |
|---|---|
| Less space everywhere: header band, cards, purple band in one line from 900 pixels, tables, forms, filters, tabs, steps, footer | `assets/css/kudix.css` |
| Assistant for staff: how a job is done, who may do it, figures and records the person may already see | `tenant/assistant.php` |
| Assistant for customers: their own balances, loans, entries, and help | `customer_portal/assistant.php` |
| Assistant for the platform team | `super_admin/assistant.php` |
| Help before signing in, on the sign-in pages and the front page | `tools/blocks/LAYOUT.php`, `index.php` |
| The window itself | `assets/js/chat.js`, `assets/css/chat.css`, `chat_box` in `LAYOUT.php` |
| How a question is matched to an answer; the list of tasks, now shared with Find a task and longer | `tools/blocks/CHAT.php`, `GUIDE.php` |
| New pictures on the front page | `assets/images/screens/` |

How it works: rules on this server, no outside service, no cost for each question. Every figure uses the permission, reach and plan module of the page it comes from. It only reads. Questions are not stored on the server; the talk stays in the browser tab until the person signs out. No table changed. Tests: `tests/assistant_test.php`.

## Institution logo beside the KUDIX logo, and a more interactive assistant (2026-12-27)

Asked by the owner: finish the customer photos and the assistant, let institutions upload their logo and see it beside the KUDIX logo, and put both on every receipt and report. "Organization logo alongside the institution logo" was read as the institution's logo beside the KUDIX logo.

| Added or changed | Where |
|---|---|
| Logo and photo upload without PHP's `gd`: only the drawing parts of a PNG or JPG are kept | `tools/blocks/UPLOAD.php` |
| Preview before sending; large pictures are made smaller and empty borders of logos cut off in the browser | `assets/js/kudix.js` |
| Both logos on the dashboard, footer and top bar, for staff and customers | `tools/blocks/LAYOUT.php`, `assets/css/kudix.css` |
| Sign-in page with the institution's logo and code on a device that was used before | `tools/blocks/PAGE_LOGIN.php`, `LAYOUT.php` |
| Letterhead with both logos on every printed page; both logos on receipts, the deposit certificate and the loan agreement | `LAYOUT.php` (`letterhead`, `paper_logos`), the receipt pages |
| Both logos at the top of Excel reports | `tools/blocks/SPREADSHEET.php` |
| Assistant: figures for any day, week, month or year; "and last month?"; asks for which customer and opens the page filled in; customer cards with photo and buttons; loan calculator with the institution's products; what waits, with a number on the button; suggestions while typing; step by step guidance on the page | `tools/blocks/CHAT.php`, the three `assistant.php`, `assets/js/chat.js`, `assets/css/chat.css` |

The assistant still only reads. It fills in nothing by itself and approves, pays or posts nothing. No table changed. Tests: `tests/logo_test.php`, and more checks in `tests/assistant_test.php`.

## Logo at creation, sign-in pages without scrolling, and an assistant for any question (2026-12-27)

Asked by the owner: let the Super Admin upload a logo when creating an institution; let sign-in and sign-up pages fit the screen; let institution information be edited on its profile; show the institution's logo beside the KUDIX logo to whoever signs up for it; let the assistant answer every question, not only those about the system.

| Added or changed | Where |
|---|---|
| Logo when an institution is created; nothing is saved when the picture is refused | `super_admin/add_tenant.php` |
| Institution profile: all details and the logo in one form, **Update institution**, sign-in addresses to give out | `super_admin/tenant_profile.php`, `tenant/settings.php` |
| Logos in the list of institutions | `super_admin/tenants.php`, `super_admin/download.php` (new) |
| Sign-in, password and first-use pages show both logos: from the link, from the address (`?i=CODE`), or as soon as the institution code is typed | `tools/blocks/PLACE.php` (new), `PAGE_LOGIN.php`, `PAGE_FORGOT.php`, `PAGE_RESET.php`, `customer_portal/activate.php` |
| Those pages fit the window; checked at 1366×650, 1024×600, 390×740 and 360×600 | `assets/css/kudix.css` |
| General questions answered by Claude, an AI model of Anthropic, with sources from the internet | `tools/blocks/AI.php` (new), the three `assistant.php`, `assets/js/chat.js`, `assets/css/chat.css` |
| Switch, key, model, who may ask, daily limits, what was used, connection test | `super_admin/ai_settings.php` (new), under Administration, **Assistant** |
| Sums, percentages, today's date, the day of a date and days until a date, without the AI | `tools/blocks/CHAT.php` |

What the assistant sends and what it does not: figures, customers, accounts, tasks and questions that KUDIX has an answer to are handled on this server as before. Only a question that nothing here fits goes to Anthropic, with the last six general questions and the help texts for that person's area. Customer names, phone, account and ID numbers and email addresses are replaced first. The audit log says that someone asked and how much it used, not what they asked. The answer is shown as plain text and can start nothing.

It is **off until the owner enters a key** of their own Claude account. It was tested against a stand-in, not against the real service. If the model declines a question, the service may pass it to another Claude model (`fallbacks: default`); this is on for Opus and Sonnet. No table changed; the settings are rows in `platform_settings`. Tests: `tests/ai_test.php`, and more checks in `tests/logo_test.php`.

### Smaller, round logos

The owner found the logos too big and asked for circles in place of the hexagons. Both logos now stand on small white circles at sign-in, on dashboards, in the footer, in the list of institutions and on the profile. The KUDIX logo in the top bar and on the front page is smaller, and so are the logos on receipts and printed pages, which have no shape behind them. No logo is cut or stretched. Only `assets/css/kudix.css` and `index.php` changed. On phones, a waiting request now shows its amount and button below its text.

## SMS for everything on an account, emails to institutions, birthday wishes (2026-12-27)

Asked by the owner: SMS to customers for every transaction and whatever they need to know about their account; emails to institutions about their subscription, every action on their account, and announcements; birthday SMS to customers and staff.

| Added or changed | Where |
|---|---|
| 18 new messages: interest, charge or penalty on a loan, loan fee, account closed, dormant, usable again, frozen, held, released, details changed, identity check, customer status, new repayment plan, changed deposit instruction, failed payment, online security, two birthday wishes | `tools/blocks/NOTIFY.php` and the pages where these things happen |
| Emails to institutions: plan, account, support, announcements, staff and connections | `tools/blocks/INSTITUTION.php`, `INSTITUTION_SEND.php` (new) |
| Mail server, kinds of email, log, send again, stop | `super_admin/institution_emails.php` (new) |
| Announcements also by email, at their start time | `super_admin/announcements.php` |
| Birthday wishes, and sending of all emails | `jobs/messages.php` |
| Date of birth of staff | `tenant/staff_member.php` |
| Table `institution_emails`, column `users.date_of_birth` | `database/database.sql`, `tools/upgrade_database.php` |

Choices made, which the owner can change:

- SMS go only to customers whose agreement is recorded, birthday wishes too.
- Messages about freezing and holds start switched off, and a suspension is never announced, so that a customer under investigation is not warned. A loan write-off is not announced either.
- A changed phone number or email address is told to the old one as well. The new one is not named to the customer's old phone.
- Emails about support say that there is an answer, not what it says.

Emails and SMS were tested against stand-ins, not with a real provider. Tests: `tests/emails_test.php` (new), and more checks in `tests/sms_test.php`.

### The page after a quiet time

Asked by the owner: a beautiful page with the KUDIX logo, a transparent background and animation when someone is signed out for being idle. It now shows the logo on its round plate with light circling it, on a see-through card over a slowly moving sky, with the institution's name and **Sign in**. The page that was open is removed first, so nothing of it shows through the card. People who prefer less movement see it standing still. Only `assets/js/kudix.js` and `assets/css/kudix.css` changed; when and why KUDIX signs someone out did not.

### The same design for signing in and out

Asked by the owner after seeing that page. Sign-in, forgotten password, new password and first use, in all three areas, now have the same moving sky and see-through card; the two-part page with the slanted dark side is gone. Both logos stay at sign-in, each with light circling it. Signing out no longer returns to the sign-in form but ends on its own page, **You have signed out**, shown only to the browser that signed out. After a mistake the card stands still and the message comes first. On a computer that draws slowly the background rests by itself (`skyPace()` in `kudix.js`); on this computer it runs at 59 pictures a second. No scrolling at 1366x768, 1366x650, 1024x600, 390x740 and 360x600, also with an error message. Files: `tools/blocks/LAYOUT.php`, `PAGE_LOGOUT.php`, `assets/css/kudix.css`, `assets/js/kudix.js`; more checks in `tests/auth_test.php`. No table changed.

## Smaller logos with a turning light

The owner asked for smaller logos of the institution and KUDIX on all pages, with the turning light of the sign-in pages around them.

- Every logo on a screen now stands in the same white circle (`.k-plate` in `assets/css/kudix.css`) with two fine rings of light that turn slowly in opposite directions: top bar, phone menu, dashboard band, footer, institution profile, sign-in and signed-out pages, error pages and the public front page.
- The logos are about a quarter smaller. `--p` sets the width of the circle and `--r` the thickness of the ring. The logo keeps its proportions.
- The list of institutions shows the logos smaller but without rings, so that a long list stays quiet.
- On paper the logos are smaller and have neither circle nor ring. In Excel files they are smaller too.
- The rings stand still for people who prefer less movement, and on a computer that draws fewer than 25 pictures a second (`skyPace()` in `assets/js/kudix.js`, now on every page with a logo). A dashboard with the rings ran at 60 a second on the owner's computer, the same as without them.
- The example pictures on the front page were taken again. No database change.

## Lower input boxes and shorter dashboards

Asked by the owner after trying the system: lower input boxes, no coloured ring around a box that is clicked, especially at sign-in, and fewer things on the dashboards.

- Input boxes are 25 px high instead of 30, at sign-in 32 instead of 38. On touch screens they stay about 38 px at sign-in, so that a finger hits them.
- A box in use has a thin coloured edge and no ring. Links and buttons still show a ring for people who move with the keyboard, now light purple instead of gold at sign-in. All in `assets/css/kudix.css` and `chat.css`.
- Staff dashboard: removed **Your access** (the role and a single branch now stand under the title), **Overdue loans** (the same figure is in **Loans by lateness**), **Active staff**, and four quick buttons that repeat the menu. **Pending approvals** is not shown to people who decide, because the menu and the list above show it. Cards for waiting work appear only while something waits.
- Owner dashboard: removed **Annual recurring revenue**, **Newest institutions** and **Recent activity**, which are under Institutions and Audit log. **Read-only or suspended** appears only when there is one.
- Customer portal: **Next loan payment** appears only with an open loan; five latest entries instead of eight.

No table changed. Two checks in `tests/tenant_test.php` now read the number in the menu.

## Trial data in the practice institution

The owner asked for data in every part of the system, in the practice institution Success MME (code ONE), to click through it and give feedback. No figure, rate or charge in it is a recommendation; all people and organisations are made up.

- The data was entered through the pages of a separate copy, day by day from 1 September to 26 December 2026, with different staff asking and approving and with a real day close each time. The books of every day agree. The result was then brought into the practice database in one step, after a rehearsal and two backups (`kudix-before-trial-data-…` and `kudix-just-before-trial-import-…` in the private backups folder).
- The owner's own practice records were kept: the open till of `teller`, the approved deposit request, the four Example customers and their accounts.
- To allow the earlier months, the ledger account settings of this institution now start on 1 January 2026. The provider type "Bank transfer" was switched on for the platform; it sends nothing.
- Left empty on purpose: messages (they would reach real telephone numbers), online payment providers, USSD, support answers, announcements and two-factor sign-in.
- Two small faults found and corrected: cashiers saw a link to **12-month trends** that they cannot open, and the request to open a "Business account" said "account" twice.

## Pages completed
| Page | Purpose | Permission |
|---|---|---|
| `super_admin/login.php`, `tenant/login.php` | Sign-in with optional second step | Public |
| `*/logout.php` | Sign-out | Signed in |
| `*/forgot_password.php` | Request a reset link | Public |
| `*/reset_password.php` | Set a password from a link | Valid single-use link |
| `*/security.php` | Own password, two-factor, sessions, sign-in history | Signed in |
| `super_admin/audit_logs.php` | Platform audit events and export | `platform_audit.view`, `.export` |
| `tenant/audit_logs.php` | Tenant audit events and export | `audit.view`, `.export` |
| `super_admin/dashboard.php` | Platform totals, expiries, support queue, activity | `platform_dashboard.view` |
| `super_admin/tenants.php` | Institution list | `platform_tenants.view` |
| `super_admin/add_tenant.php` | Create an institution | `platform_tenants.create` |
| `super_admin/tenant_profile.php` | Details, status changes, invitation link | `platform_tenants.view`, `.edit`, `.suspend`, `.activate`, `.archive` |
| `super_admin/plans.php` | Prices, limits, modules | `platform_plans.view`, `.create`, `.edit` |
| `super_admin/institution_emails.php` | Mail server, kinds of email and log of emails to institutions | `platform_settings.view`, `.edit` |
| `super_admin/subscriptions.php` | Plan changes, renewal, cancellation | `platform_subscriptions.view`, `.create`, `.edit` |
| `super_admin/billing.php` | Invoice list and export | `platform_billing.view`, `.export` |
| `super_admin/invoice.php` | Invoice, payments, reversals, printing | `platform_billing.view`, `.post`, `.reverse` |
| `super_admin/reports.php` | Revenue and subscription reports | `platform_reports.view`, `.export` |
| `super_admin/tickets.php` | Support queue and replies | `platform_tickets.view`, `.edit` |
| `super_admin/support_access.php`, `support_view.php` | Request and use approved access to an institution | `platform_support_access.view`, `.request` |
| `super_admin/announcements.php` | Notices to institutions | `platform_announcements.view`, `.create`, `.edit` |
| `super_admin/admins.php` | KUDIX team accounts | `platform_admins.view`, `.create`, `.edit`, `.suspend` |
| `super_admin/settings.php` | Billing details, tax, defaults, maintenance mode | `platform_settings.view`, `.edit` |
| `tenant/subscription.php` | The institution's plan, usage and invoices | `settings.view` |
| `tenant/support.php` | Tickets; approve or end KUDIX access | `support.view`, `.create`, `support_access.view`, `.approve` |
| `tenant/dashboard.php` | Live figures by permission and reach, branch table, recent transactions, setup steps | `dashboard.view`; each figure also needs its own module permission |
| `tenant/branches.php` | Branches, managers, suspend, reopen, close | `branches.view`, `.create`, `.edit` |
| `tenant/staff.php` | Staff list and filters | `staff.view` |
| `tenant/staff_member.php` | Add or manage a person: branches, roles, links, access | `staff.view`, `.create`, `.edit`, `.suspend`, `roles.assign` |
| `tenant/roles.php` | Roles and their permissions | `roles.view`, `.create`, `.edit` |
| `tenant/settings.php` | Institution details, logo, colour, receipts, dates, sign-in rules, self-approval | `settings.view`, `.edit` |
| `tenant/download.php` | Serves private files | Signed in (logo), `kyc.view` (KYC documents), `customers.view` (customer photo) |
| `tenant/customers.php` | Customer list, search and export | `customers.view`, `.export` |
| `tenant/customer_add.php` | Register individual, joint, group or business customers | `customers.create` |
| `tenant/customer.php` | Profile, KYC, documents, notes, status, accounts | `customers.view`; actions need `customers.*`, `kyc.*`, `customer_notes.*` |
| `tenant/savings_products.php` | Products, interest, branches and fees | `savings_products.view`, `.create`, `.edit` |
| `tenant/savings_open.php` | Request an account | `savings_accounts.create` |
| `tenant/savings_accounts.php` | Account list and export | `savings_accounts.view`, `.export` |
| `tenant/savings_account.php` | One account: status, holds, signatories, charges, closing | `savings_accounts.view`; each action needs its own permission |
| `tenant/statement.php` | Statement, passbook layout, print and CSV | `savings_accounts.view`, `savings_transactions.view`, `.export` |
| `tenant/counter.php` | Deposits, withdrawals, transfers | `savings_transactions.deposit`, `.withdraw`, `.transfer` |
| `tenant/till.php` | Open, fund, count and close one's own till | `teller_sessions.open`, `.close` |
| `tenant/cash.php` | Vaults, tills, limits, cash movements, till differences | `tellers.*`, `cash.*`, `teller_sessions.view`, `.approve` |
| `tenant/approvals.php` | Decide requests | `approvals.view`, `.approve`, and the permission of the action |
| `tenant/savings_transactions.php` | Transaction list and export | `savings_transactions.view`, `.export` |
| `tenant/receipt.php` | Receipt and reversal request | `savings_transactions.view`, `.reverse` |
| `tenant/day_close.php` | Close the business date | `periods.view`, `.close` |
| `tenant/closed_days.php` | Every closed day with its totals, and one day with all of its entries | `periods.view`, and the right to see each figure |
| `tenant/susu_products.php` | Cycle, commission and branches | `susu_products.view`, `.create`, `.edit` |
| `tenant/routes.php` | Routes, days, targets, collectors and their cash limit | `routes.view`, `.create`, `.edit` |
| `tenant/collection_sheet.php` | Printable sheet of a route | `routes.view` |
| `tenant/susu_accounts.php` | Susu account list and export | `susu_accounts.view`; `susu_collections.export` |
| `tenant/susu_open.php` | Open a susu account | `susu_accounts.create` |
| `tenant/susu_account.php` | One susu account: cycle, activity, changes | `susu_accounts.view`, `.create`, `.edit` |
| `tenant/collect.php` | Record contributions on a route or at a till | `susu_collections.create` |
| `tenant/remittances.php` | Hand over, receive and review collectors' cash | `remittances.view`, `.create`, `.approve` |
| `tenant/susu_payout.php` | Pay out a cycle | `susu_payouts.create` |
| `tenant/susu_receipt.php` | Receipts and reversal requests | `susu_collections.*`, `susu_payouts.*`, `remittances.*` |
| `tenant/susu_statement.php` | Customer statement, print and CSV | `susu_accounts.view`, `susu_collections.view`, `.export` |
| `tenant/susu_report.php` | Route and collector performance, missed contributions | `susu_collections.view`, `.export` |
| `tenant/loan_products.php` | Loan terms, fees, eligibility and approval stages | `loan_products.view`, `.create`, `.edit` |
| `tenant/loan_applications.php` | Application list and export | `loan_applications.view`, `.export` |
| `tenant/loan_apply.php` | New application or draft changes | `loan_applications.create`, `.edit` |
| `tenant/loan_application.php` | Checks, assessment, guarantors, collateral, documents, decisions | `loan_applications.*`, `loan_collateral.*` |
| `tenant/loans.php` | Loan list and export | `loans.view`, `.export` |
| `tenant/loan.php` | One loan: payout, schedule, charges, follow-up, changes, write-off | `loans.*`, `loan_recovery.*` |
| `tenant/loan_repay.php` | Repayments and early payoff | `loans.repay` |
| `tenant/loan_receipt.php` | Receipts and reversal requests | `loans.view`, `.reverse` |
| `tenant/loan_statement.php` | Loan statement, print and CSV | `loans.view`, `.export` |
| `tenant/loan_report.php` | Portfolio at risk, lending, collection, coming instalments | `loans.view`, `.export` |
| `tenant/cash_book.php` | Movements of one till, vault or collector | `cash.view` |
| `tenant/chart_of_accounts.php` | Ledger accounts and their balances | `accounts.view`, `.create`, `.edit` |
| `tenant/posting_accounts.php` | The account behind each automatic posting | `gl_mappings.view`, `.edit` |
| `tenant/journals.php` | Entry list and export | `journals.view`, `.export` |
| `tenant/journal.php` | One entry; reversal request | `journals.view`, `.reverse` |
| `tenant/journal_new.php` | Entry by hand | `journals.create` |
| `tenant/ledger.php` | Movements and balance of one account | `journals.view`, `.export` |
| `tenant/financial_statements.php` | Trial balance, income statement, balance sheet, cash flow statement | `reports_financial.view`, `.export` |
| `tenant/periods.php` | Close months and the financial year | `periods.view`, `.create`, `.close` |
| `tenant/bank_accounts.php` | The institution's bank accounts | `bank_accounts.view`, `.create`, `.edit` |
| `tenant/bank_statement.php` | Import a bank statement; start a reconciliation | `reconciliations.view`, `.create` |
| `tenant/bank_reconcile.php` | Match a statement with the ledger | `reconciliations.view`, `.create`, `.approve` |
| `tenant/reconciliations.php` | Records against the ledger | `reconciliations.view`, `.create`, `.approve` |
| `tenant/cash_differences.php` | Clear shortages and overages; a collector's lost cash | `journals.view`, `.create` |
| `tenant/loan_provisions.php` | Loan classes, percentages and provision runs | `journals.view`, `.create`, `gl_mappings.edit` |
| `tenant/interest_corrections.php` | Correct savings interest not paid yet | `savings_interest.post` |
| `tenant/deposit_products.php` | Fixed deposit terms, interest and early withdrawal | `fixed_deposits.view`, `.edit` |
| `tenant/fixed_deposits.php` | Deposit list, maturities and export | `fixed_deposits.view`, `.export` |
| `tenant/deposit_open.php` | Ask for a fixed deposit | `fixed_deposits.create` |
| `tenant/fixed_deposit.php` | One deposit: pay out, renew, early withdrawal | `fixed_deposits.view`, `.create`, `.break` |
| `tenant/deposit_receipt.php`, `deposit_certificate.php` | Receipt with reversal request; certificate to print | `fixed_deposits.view`, `.reverse` |
| `tenant/expenses.php` | Expense list and export | `expenses.view`, `.export` |
| `tenant/expense.php` | Ask for, pay and reverse an expense | `expenses.view`, `.create`, `.post`, `.reverse` |
| `tenant/expense_setup.php` | Categories, suppliers, repeating expenses | `expenses.view`, `.post`, `.create` |
| `tenant/other_income.php` | Income not from customers | `other_income.view`, `.create`, `.reverse` |
| `tenant/budgets.php` | Budgets by account, branch and month; Excel | `budgets.view`, `.create`, `.edit`, `.approve` |
| `tenant/expense_report.php` | Spending and income against budget | `expenses.view`, `.export` |
| `tenant/notifications.php` | A person's own notices | Signed in |
| `tenant/messages.php` | Message texts, announcements, delivery log | `messages.view`, `.edit`, `.create`, `.send` |
| `tenant/assistant.php`, `customer_portal/assistant.php`, `super_admin/assistant.php` | Answers for the small chat window | Signed in; each figure needs its page's permission |
| `tenant/sms_settings.php` | API key, URL and sender ID, which SMS go out, send what is waiting | `integrations.view`, `.edit`, `.test`; `messages.edit`, `.send` |
| `tenant/integrations.php` | Connections to providers | `integrations.view`, `.edit`, `.test` |
| `tenant/payments.php` | Provider payments, what needs attention, export | `payments.view`, `.export` |
| `tenant/payment_new.php` | Ask a customer to pay, record a transfer, ask for a payout | `payments.create` |
| `tenant/payment.php` | One payment and its history | `payments.view`, `.create`, `.reconcile` |
| `tenant/payment_reconcile.php` | Compare with a provider's file; money to the bank | `payments.reconcile` |
| `tenant/portal_access.php` | Online access of one customer | `customers.view`, `.edit` |
| `tenant/reports.php` | 30 reports, with links to 5 more; print, Excel, CSV | `reports_customers`, `reports_savings`, `reports_loans`, `reports_cash`, `reports_financial`: `.view`, `.export` |
| `tenant/analytics.php` | 12-month trends | As for reports, area by area |
| `super_admin/ai_settings.php` | General questions in the assistant: key, model, limits, use | `platform_settings.view`, `.edit` |
| `super_admin/download.php` | The logo of an institution | `platform_tenants.view` |
| `super_admin/providers.php` | Which providers institutions may connect | `platform_settings.view`, `.edit` |
| `customer_portal/login.php`, `logout.php`, `forgot_password.php`, `reset_password.php`, `activate.php` | Customer sign-in, first use and password | Public or valid code |
| `customer_portal/dashboard.php`, `accounts.php`, `loans.php`, `statements.php`, `notices.php` | What the customer has and owes; statements to print or as CSV | The signed-in customer's own records |
| `customer_portal/profile.php`, `security.php`, `download.php` | Own details, message choices, phone PIN, password, two-factor; own photo | The signed-in customer |
| `webhooks/payment.php`, `message.php`, `ussd.php` | Notices from providers; phone banking | Secret address, and the provider's signature where it has one |
| `tenant/search.php`, `super_admin/search.php` | Search from the top bar | The view permission of each kind of record |
| `tenant/pulse.php`, `super_admin/pulse.php` | Tells open pages when something changed | Signed in |
| `tenant/customer_import.php` | Register many customers from Excel or CSV | `customers.create` |

`index.php` is the public front page with links to the three sign-in pages. `tenant/field_monitor.php` needs `susu_collections.view`.

## Supporting files

| File | Purpose |
|---|---|
| `database/database.sql` | Complete schema and baseline data |
| `tools/setup.php` | Creates private configuration and the first Super Admin |
| `tools/sync_blocks.php`, `tools/blocks/` | Keep repeated page code identical |
| `jobs/subscriptions.php` | Daily renewal and expiry job (command line only) |
| `jobs/payments.php`, `messages.php` | Every minute: results of provider payments; SMS, email, emails to institutions and birthday wishes |
| `jobs/cleanup.php` | Daily: removes old technical records |
| `tools/backup.php`, `restore.php` | Encrypted backup; restore into a new database, with checks |
| `tools/upgrade_database.php` | Brings an older database to the present schema version |
| `tests/schema_test.php`, `auth_test.php`, `saas_test.php`, `tenant_test.php` | Database, security, Phase 4 and Phase 5 tests |
| `tests/customers_test.php`, `counter_test.php`, `day_close_test.php` | Phase 6 tests; `bank.php` and `support.php` hold shared set-up |
| `tests/susu_test.php`, `loans_test.php`, `tills_test.php` | Phase 7 and 8 tests, and cash between tills and branches |
| `tests/staff_test.php` | Adding staff with ID card, picture, role, username and password; sign-in with the institution email; own password at the start and every three months; each role reaches its own pages only |
| `tests/accounting_test.php`, `closing_test.php` | Phase 10 tests; `books.php` holds shared set-up |
| `tests/everyday_test.php` | Finding work, approvals, General Manager, rules, branch limits, lowest balance, accounting overview |
| `tests/assistant_test.php` | Answers by role, reach, plan and institution; hostile questions |
| `tests/ai_test.php` | General questions: settings, what is sent and what is not, limits, failures; `fake/claude.php` stands in for the service |
| `tests/guarantee_test.php`, `duties_test.php`, `simple_test.php` | The three roles: GF, areas and agents, cash handed in; shared duties; two accounts in one browser, KYC on one page, entries between two dates |
| `tests/logo_test.php` | Logo and picture uploads, both logos on pages, receipts, reports and Excel; logo at creation, profile, sign-in by code |
| `tests/sms_test.php` | SMS settings, every new message, reminders, staff notices, sending |
| `tests/emails_test.php` | Emails to institutions: every event, announcements, mail server, sending, switches, a database not yet upgraded |
| `tests/front_test.php` | Pictures, search, live figures and Excel import |
| `tests/deposits_test.php`, `expenses_test.php`, `payments_test.php`, `portal_test.php`, `reports_test.php` | Phase 11 to 13 tests; `fake/` holds stand-in providers |
| `tests/isolation_test.php`, `security_test.php`, `concurrency_test.php`, `performance_test.php`, `backup_test.php` | Phase 14 tests; `filler.php` and `crowd.php` hold shared set-up |
| `assets/` | KUDIX theme (`css/kudix.css`), shared menu and loading script (`js/kudix.js`), Bootstrap 5.3.3, Font Awesome 6.5.2, Onest typeface |
| `documentation/` | Architecture, policies, database plan, install, security setup, operations, backup and recovery, incidents and retention, institution administrator and daily banking guides |

## Tests

| Test | MariaDB 10.4.32 | MySQL 8.0.40 |
|---|---|---|
| Schema | 80 passed, 0 failed | 80 passed, 0 failed |
| Everyday work (review before Phase 15) | 52 passed, 0 failed | 52 passed, 0 failed |
| Assistant | 106 passed, 0 failed | 106 passed, 0 failed |
| General questions in the assistant | 98 passed, 0 failed | 98 passed, 0 failed |
| Logos and pictures: upload, creation, profile, sign-in pages, receipts, reports, Excel | 96 passed, 0 failed | 96 passed, 0 failed |
| SMS settings, all messages, birthdays | 94 passed, 0 failed | 94 passed, 0 failed |
| Emails to institutions | 65 passed, 0 failed | 65 passed, 0 failed |
| Phase 3 security | 82 passed, 0 failed | 79 passed, 0 failed (before the three new checks) |
| Phase 4 SaaS portal | 109 passed, 0 failed | 109 passed, 0 failed |
| Phase 4 with the restricted database user | 109 passed, 0 failed | Not run |
| Phase 5 tenant administration | 120 passed, 0 failed | 120 passed, 0 failed |
| Phase 5 with the restricted database user | 120 passed, 0 failed | Not run |
| Phase 6 customers, KYC, products, account opening | 82 passed, 0 failed | 82 passed, 0 failed |
| Phase 6 tills, counter, approvals, reversals | 100 passed, 0 failed | 100 passed, 0 failed |
| Phase 6 day close, interest, fees, dormancy | 48 passed, 0 failed | 48 passed, 0 failed |
| All three Phase 6 tests with the restricted database user | 226 passed, 0 failed | Not run |
| Phase 7 susu, with the field monitor | 126 passed, 0 failed | 126 passed, 0 failed |
| Phase 7 with the restricted database user | 120 passed, 0 failed | Not run |
| Phase 8 loans | 141 passed, 0 failed | 141 passed, 0 failed |
| Phase 8 with the restricted database user | 141 passed, 0 failed | Not run |
| Phase 9 agents and cash, with the field monitor | 80 passed, 0 failed | 80 passed, 0 failed |
| Phase 9 with the restricted database user | 78 passed, 0 failed | Not run |
| Phase 10 accounts, entries, statements, posting accounts | 68 passed, 0 failed | 68 passed, 0 failed |
| Phase 10 reconciliation, provisions, closing | 105 passed, 0 failed | 105 passed, 0 failed |
| Front page, pictures, search, live figures, Excel import | 85 passed, 0 failed | 85 passed, 0 failed |
| Both Phase 10 tests with the restricted database user | 173 passed, 0 failed | Not run |
| Phase 11 fixed deposits | 83 passed, 0 failed | 83 passed, 0 failed |
| Phase 11 expenses, income, budgets, messages | 111 passed, 0 failed | 111 passed, 0 failed |
| Phase 12 payments, SMS, email, notices, jobs | 132 passed, 0 failed | 132 passed, 0 failed |
| Phase 13 online access and phone banking | 116 passed, 0 failed | 116 passed, 0 failed |
| Phase 13 reports and trends | 164 passed, 0 failed | 164 passed, 0 failed |
| Phase 14 isolation | 17 passed, 0 failed | 17 passed, 0 failed |
| Phase 14 security | 27 passed, 0 failed | 27 passed, 0 failed |
| Phase 14 many at once | 13 passed, 0 failed | 13 passed, 0 failed |
| Phase 14 backup and restore | 28 passed, 0 failed | 28 passed, 0 failed |
| Phase 14 speed with many records | 9 passed, 0 failed | 9 passed, 0 failed |
| Loans, day close, closing, deposits, expenses, payments, portal, reports and many at once, with the restricted database user | 892 passed, 0 failed | Not run |

All of them ran again on both servers at the end of Phase 14, on the finished code. After the logo and assistant work of 2026-12-27, and again after the general questions were added, they ran again on both, except the backup test, the speed test and the runs with the restricted database user. To run a test, import `database.sql` into a new database whose name ends in `_test`, set `KUDIX_TEST_NAME` to it, then run, for example, `W:\xamp\php\php.exe -d extension=gd tests\counter_test.php`. Each test needs a freshly imported database. `schema_test.php` uses the connection in `KUDIX_TEST_DSN`; `backup_test.php` needs `KUDIX_TEST_BIN`, the folder that holds `mysqldump` and `mysql`.

After the messages work of 2026-12-27 all suites ran again on both servers, except the backup test, the speed test and the runs with the restricted database user. In that round the loan test on MariaDB stopped at its 20-second limit while five tests ran at once, and still said "0 failed"; run alone it passed all 141 checks. A test that stops early now counts as failed.

### What Phase 14 did, and found

- **Isolation.** Every table of a second institution was filled with marked records. Signed in to the first, the test opened every page with those numbers, sent every form with them and tried 1,435 broken values: nothing of the other institution was shown or changed. Forms without their token changed nothing. A person without rights was refused everywhere.
- **Many at once.** 360 simultaneous deposits, withdrawals, transfers and repeated clicks: no overdraft, nothing posted twice, books exact. Twelve checks of one mobile money payment at the same moment, with three jobs running, posted it once.
- **Security.** All program files read for unsafe functions, queries built from visitors' input, forms without a token and stored secrets. All pages asked as a stranger, with borrowed and invented sessions, false host names and made-up file names. Provider addresses cannot point into the server's own network.
- **Backup.** Made, restored into a new database and compared, including the uploads. Changed, cut and swapped files are refused, and so is a wrong key.
- **Speed.** 5,000 customers, 100,000 transactions, 200,000 ledger lines and 1,000 loans, on this computer: half of the pages take less than 0.08 seconds and the slowest report 2.3 seconds. Three pages for one deposit take 0.2 seconds, 5,000 accounts in Excel 1.1 seconds.

Defects found and fixed in Phase 14:

- the dashboard took 7 seconds with many records, two reports 8 and 36 seconds; now under 1 second;
- closing a day with 5,000 accounts and 1,000 loans took 22 seconds; now 4 to 9 seconds;
- a provider connection whose saved keys can no longer be read stopped the page; now it is explained, and no payment is marked failed because of it;
- branch managers could export financial reports they may not see (standard role for new institutions);
- wrong input could cause an error page in budgets, vaults and the customer page;
- the ledger page of a busy account was very large; it now shows 500 lines first;
- the top menu needed two lines for people with every right.

The stall noted after Phase 10 is explained. The loan test closes about five months in one step, with thousands of small database steps. That passed the test's limit of 20 seconds only when several tests ran at once on this computer. 22 repeat runs under load did not show it again, and no single statement was slow. Loans are now handled in groups, which removes most of those steps.
Also passed: every Phase 10 page reviewed in Microsoft Edge, with the income statement, new entry and reconciliation also at phone width; balance sheet and bank reconciliation printed to PDF; 696 repeated-code copies compared with 0 differences.

Pictures, search, live figures and Excel import on 2026-12-27, at the owner's request, without a database change. Customer photos beside every customer; one search in the top bar and search boxes on long lists; dashboards, their charts and the busiest lists refresh by themselves; customers, accounting entries and bank statements come in from Excel. A deposit made by another person appeared on an open dashboard after about 4 seconds. Twenty-nine pages were checked at phone and small laptop width with no overflow. `front_test.php` is new. It found and led to fixes for: an error on the dashboard of an institution without movements, platform search and live figures asking for a new sign-in, and organisations in a file checked as people.

Fourth design round on 2026-12-27, after a picture the owner supplied: figure cards with a coloured edge, icon and note on every page that has them; both dashboards arranged with a chart, a side panel and paired panels. The institution chart covers 30 days; the platform chart covers 12 months. New checks in `counter_test.php` compare the chart with the records, per branch and per institution. No change to rules, permissions or the database.

Third design round on 2026-12-26, at the owner's request: smaller cards, simpler pages and buttons, more space between menu items, a top bar that stays while scrolling, and see-through dropdowns. No change to rules, permissions or the database.

Second design round on 2026-12-26, at the owner's request: the KUDIX logo from the project PDF on the top bar, phone menu, sign-in and password pages, error pages, platform invoices and browser tabs; the dashed strip and woven pattern removed; no shadows on dropdowns; smoother menus and page changes. No change to rules, permissions or the database.

Redesign on 2026-12-26, at the owner's request, before Phase 11: the side menu became a top bar with dropdowns; new theme, typeface and loading states; no change to rules, permissions or the database. All page tests were run again on MariaDB with 0 failures; they were not repeated on MySQL 8. Twenty-four pages were checked for overflow at phone width, and printouts were checked again. One test in `saas_test.php` failed near midnight because it used the computer's timezone; it now uses Accra time.

At the end of Phase 9: every Phase 9 page reviewed in Microsoft Edge, with the agent's page at phone width; agent statement and receipt printed to PDF; 546 repeated-code copies compared with 0 differences.

At the end of Phase 8: every Phase 8 page reviewed in Microsoft Edge, with one also at phone width; loan statement and receipt printed to PDF; schedules for all three methods match the worked examples in `02_FINANCIAL_POLICIES.md` section 4; 471 repeated-code copies compared with 0 differences.

At the end of Phase 7: every Phase 7 page reviewed in Microsoft Edge, with collecting and handover also at phone width; collection sheet, receipt and statement printed to PDF; 385 repeated-code copies compared with 0 differences.

At the end of Phase 6: 284 repeated-code copies compared with 0 differences; every Phase 6 page reviewed in Microsoft Edge, with the counter, till, account and customer form also at phone width; statement and receipt printed to PDF.

Defects found and fixed in Phase 4: a query alias that is a reserved word stopped both support access pages; the daily job's lock was shared by all databases on a server; institutions had no reminder before expiry.

Defects found and fixed in Phase 5: people limited to one branch could edit institution-wide roles and settings; an oversized heading, an over-wide amount field and unclear wording when a branch cannot be closed.

## Phase 5 acceptance checklist

- [ ] Institution details, logo, colour and receipt wording saved; the receipt preview is right
- [ ] Two branches added; one suspended and reopened
- [ ] A branch that still has staff cannot be closed
- [ ] Teller and branch manager added; each uses their link and signs in
- [ ] The branch manager sees only their own branch; the teller sees no institution totals
- [ ] A role copied, changed and given to someone with an end date
- [ ] An administrator cannot change their own roles, and the last administrator cannot be removed
- [ ] A person suspended (signed out at once), reactivated, and another archived
- [ ] All of these changes appear in the audit log
- [x] Owner confirms the permission rule in `01_ARCHITECTURE.md` section 6, and Q9
- [x] Owner answers Q8 and Q10
- [x] Owner approves the start of Phase 6

Only the last three were confirmed by the owner's approval; the manual checks above them have not been reported as done.

## Phase 6 acceptance checklist

- [ ] Product added with limits, interest and a fee; the accountant agrees with the settings
- [ ] Vault and till added; vault cash approved by a second person
- [ ] Customer added; a second customer with the same phone, email or ID number is refused
- [ ] KYC submitted by one person and approved by another
- [ ] Account requested by customer service and approved by a manager
- [ ] Till opened, cash sent and accepted
- [ ] Deposit, withdrawal with fee and transfer posted; receipt printed
- [ ] Withdrawal above the limit pays nothing until approved
- [ ] Receipt reversed after approval; both entries appear on the statement
- [ ] A teller in one branch cannot list another branch's accounts
- [ ] Till counted with a difference; the supervisor sends it back, then accepts it
- [ ] Day closed; the interest matches a hand calculation, and records match the ledger
- [x] Owner approves the Phase 6 rules in `02_FINANCIAL_POLICIES.md` section 6 (approved with the start of Phase 7)
- [x] Owner approves the start of Phase 7

The manual checks above the last two have not been reported as done.

## Phase 7 acceptance checklist

- [ ] Susu product added; the accountant agrees with the commission
- [ ] Route added with days, target, collector and cash limit
- [ ] Susu account opened; its dates skip days the route is not visited
- [ ] Collector records payments on a phone and shows the receipt
- [ ] Collector stopped at the cash limit
- [ ] Cash handed over and counted by a teller
- [ ] Handover with a shortage reviewed by a supervisor
- [ ] Cycle paid out in cash, and another into savings; the commission is right
- [ ] Early payout approved by a second person
- [ ] Contribution reversed after approval
- [ ] Collection sheet, statement and report printed
- [ ] Day closed; susu records match the ledger
- [x] Owner approves the susu rules in `02_FINANCIAL_POLICIES.md` section 7 (approved with the start of Phase 8)
- [x] Owner approves the start of Phase 8

The manual checks above the last two have not been reported as done.

## Phase 8 acceptance checklist

- [ ] Loan product added; the accountant agrees with interest, fees, penalties and approval stages
- [ ] Application made, with a guarantor, collateral and a document
- [ ] Assessment saved; the share of income is right
- [ ] Approved in stages by different people
- [ ] Paid out by someone other than the applicant and last approver
- [ ] Schedule checked against a hand calculation
- [ ] Repayments taken in cash, from savings and by bank
- [ ] Days closed until an instalment is overdue; overdue days and penalty are right
- [ ] Loan paid off early; the interest saved is right
- [ ] Loan rescheduled; the old schedule is kept
- [ ] Repayment reversed after approval
- [ ] Loan written off and a recovery recorded
- [ ] Loan report and statement printed; day close agrees with the ledger
- [x] Owner approves the loan rules in `02_FINANCIAL_POLICIES.md` section 8 (approved with the start of Phase 9)
- [x] Owner approves the start of Phase 9

The manual checks above the last two have not been reported as done.

## Phase 9 acceptance checklist

- [ ] Cash given to another till, and cash sent to another branch
- [ ] Cash book printed; day close agrees with the ledger
- [x] Owner approves the rules in `02_FINANCIAL_POLICIES.md` section 9 (approved with the start of Phase 10)
- [x] Owner approves the start of Phase 10

The manual checks above the last two have not been reported as done.

## Phase 10 acceptance checklist

- [ ] Second accountant added, or `journals.approve` given to another role
- [ ] Chart of accounts and posting accounts checked by the accountant
- [ ] Entry made by one accountant and approved by another; the maker cannot approve it
- [ ] Wrong entry reversed; both entries stay in the ledger
- [ ] A receipt found from its ledger entry
- [ ] Bank account added, statement imported and reconciled; someone else approves
- [ ] Records against the ledger recorded and approved
- [ ] Till shortage cleared through an approved entry
- [ ] The accountant enters loan classes and percentages; a provision run agrees with a hand calculation
- [ ] A month closed; an entry dated in it is refused
- [ ] Year closed on a test copy; the result is in retained earnings
- [ ] Statements printed; the accountant confirms their layout
- [ ] Owner approves the rules in `02_FINANCIAL_POLICIES.md` section 10
- [ ] Owner approves the start of Phase 11

## Phase 11 acceptance checklist

- [ ] Fixed deposit product added; the worked-out interest agrees with a hand calculation
- [ ] Deposit opened from savings and approved by a second person; certificate printed
- [ ] Deposit taken out early on a test copy: lower rate, full principal (Q15 default agreed, or another rule given)
- [ ] Matured deposit paid out and another renewed
- [ ] Expense asked for with its bill, approved by someone else, then paid; the entry is in the ledger
- [ ] Budget approved and compared in the spending report
- [ ] Message texts read and corrected in the institution's own words
- [ ] Owner approves the rules in `02_FINANCIAL_POLICIES.md` sections 11 to 13

## Phase 12 acceptance checklist

- [ ] Practice copy upgraded to schema 1.1.0 (`INSTALL_DATABASE.md` section 6), after a backup
- [ ] Merchant agreements and test keys obtained: MTN, Paystack, and others the owner wants
- [ ] For each provider, in its test environment: connection tested, one payment in, one out, one refused, one left unanswered
- [ ] The posted amounts agree with the provider's own report under **Provider reconciliation**
- [ ] SMS sender name approved; one test message and one email received
- [ ] USSD: short code and provider contract; PIN, balance and wrong PIN tried on a real phone
- [ ] Owner approves the rules in `02_FINANCIAL_POLICIES.md` section 14

## Phase 13 acceptance checklist

- [ ] Each area's reports read by the person who will use them; totals agree with the ledger
- [ ] A branch manager sees only their own branches
- [ ] Report downloaded as Excel and opened in Excel; printed, and saved as PDF
- [ ] Customer started with a starting code, signed in on a phone and downloaded a statement
- [ ] Access stopped by staff; the customer is signed out
- [ ] Q16 answered: which regulatory returns and tax rules apply, with their official forms
- [ ] Owner approves the rules in `02_FINANCIAL_POLICIES.md` section 15

## Phase 14 acceptance checklist

- [ ] Owner has read the results below
- [ ] Backup key made and stored apart; first backup made and restored on another computer
- [ ] Names and phone numbers entered in `INCIDENTS_AND_RETENTION.md`; retention periods decided with a legal adviser
- [ ] Independent security test and accounting review ordered. **These tests were made by the builder of the program and do not replace either**
- [ ] Owner approves the start of Phase 15

## The specification's acceptance criteria (section 29)

| Criterion | Tested by | Result |
|---|---|---|
| Several institutions; staff reach only their own | `saas`, `isolation` | Passed |
| Changing an ID, institution, branch or address gets past nothing | `isolation`, `tenant`, `security` | Passed |
| Permissions checked on the server for every action | `isolation` (a person without rights, on every page and form) | Passed |
| Customer registration and KYC review | `customers` | Passed |
| Deposits, withdrawals, transfers: balances and ledger | `counter`, `concurrency` | Passed |
| Susu collections and handovers agree | `susu` | Passed |
| Loan schedules follow the documented rules; repayments | `loans` | Passed |
| Till opening, activity, counting and closing | `counter`, `tills` | Passed |
| Every entry balances; statements agree with the ledger | `accounting`, `closing`, `schema` | Passed |
| Provider notices authenticated, verified, never posted twice | `payments` | Passed against stand-ins; **not with real providers** |
| Reversals keep the original | `counter`, `susu`, `loans`, `closing`, `expenses`, `payments` | Passed |
| Reports: live, right reach, permission for exports | `reports`, `isolation` | Passed |
| Plan limits and expiry without losing records | `saas`, `tenant` | Passed |
| Backups can be restored | `backup` | Passed |
| Works on computers and phones | Every new page viewed in Microsoft Edge at 1366 and 390 pixels | Passed; not tried on Safari, Firefox or real phones |

## Installed copy on this computer

Installed 2026-12-26 at `http://localhost/kudix`: database `kudix`, database user `kudix_app`, private folder `W:\xamp\kudix_private`. It is a development installation holding made-up practice data only. Susu and loan samples were added on 2026-12-26; a backup from before that is in `W:\xamp\kudix_private\backups`. 

Upgraded on 2026-12-27 with the owner's approval: schema 1.1.0; institution ONE moved from Starter to a plan named **Practice, all modules** (every module, no limits, Starter's price); its `admin` also holds the General Manager role. These two changes were made on the server, not through the pages, and are in the audit log. The backup from just before is `W:\xamp\kudix_private\backups\kudix-before-upgrade-20261227-002842.sql`; it was restored on a test server and compared. Institution TWO stays on Starter. On the same day, also approved: a backup (`kudix-before-sms-20261227-014632.sql`), the SMS provider type switched on, and the Windows task **KUDIX messages**, which sends waiting SMS every minute while this Windows user is signed in. Before real use, reinstall with an empty database.

Upgraded to schema 1.2.0 on 2026-12-27 with the owner's approval. The backup from just before is `W:\xamp\kudix_private\backups\kudix-before-1.2.0-20261227-083232.sql`; it was restored on a separate server and compared before the upgrade. No existing record changed. All five jobs are scheduled in Windows: **KUDIX messages** every minute, and since the same day **KUDIX subscriptions** daily at 00:15 Ghana time, which is 16:15 (17:15 in summer) on this computer's clock. **KUDIX backup** runs daily at 23:30 Ghana time (15:30 here, 16:30 in summer) into `C:\kudix_backups`, encrypted, kept 30 days, with the read-only account `kudix_backup`. The first backup was restored on a separate server on 2026-12-27 in 13 seconds and all 17 checks were OK. C: and W: are on one physical disk, so copies elsewhere are still needed. **KUDIX payments** runs every minute and **KUDIX cleanup** daily at 01:00 Ghana time (17:00 here, 18:00 in summer).

## Guarantee fund, areas and three roles (2026-12-28, on the owner's order)

- Three roles: General Manager, Accountant, Cashier. Institutions registered from now on start with these.
- Every customer has a loan repayment account (from 100000001000) and a GF account (from 200000001000).
- A loan application cannot be sent before the GF holds the percentage set on the loan product. The General Manager approves every loan.
- New pages: `areas.php`, `balance.php`, `deposit_reconcile.php`. Cashiers with till, limits and areas are created on `staff_member.php`.
- Guarantors with picture belong to the customer and are copied to each application.
- Rules: `02_FINANCIAL_POLICIES.md` section 16. How to work: `DAILY_BANKING_GUIDE.md` section 0.
- Tests: new suite `tests/guarantee_test.php` (101 checks). The older suites run with `tests/roles.php`, the wider set of roles. All suites pass. Two timed out or differed by a time stamp when many ran together, and passed alone.

**Day close (2026-12-28).** The Close day button always shows, and is switched off until the list above it is empty. The General Manager and the accountant can close a till left open and cancel an old collector handover on the same page. Before this, nobody with the three roles could clear a collector handover, so the day could not close. 17 new checks in `tests/guarantee_test.php` (118).

**GF in red or green (2026-12-28, asked by the owner).** The GF must be at least 10% of the loan. New block `GFCHECK` works out what a customer's free GF covers; the top search, Customers, the customer page, Balance check, GF deposits and New loan application show it in red (below 10%, no loan), green (largest loan covered) or grey (held for the running loan). New loan application does not open for a customer in red or grey, and the server refuses an amount above what the GF covers. Balance check has a box to try an amount. `guarantee_test.php` covers one pesewa below 10% and exactly 10%.

**Practice copy.** Backup from just before: `W:\xamp\kudix_private\backups\kudix-before-1.3.0-20261227-221815` (`.sql`, `-uploads`, `-code.zip`). Its database was restored on a separate server, where the whole change was rehearsed. In Success MME 12 staff accounts and in institution TWO one account were suspended, not deleted; 8 open requests were cancelled; applications under review went back to draft; six areas were made up for the trial; running loans got GF deposits of the example 10%. Loan LA-000001 has none, because its customer is suspended.

**Practice copy cleaned (2026-12-28, on the owner's order).** Backup: `W:\xamp\kudix_private\backups\kudix-before-cleaning-20261228-000435` (`.sql`, `-uploads`). Removed from Success MME: savings, susu, fixed deposits, agents, collectors, their entries in the books, 5 first example customers with 2 loans, 12 suspended staff accounts and 10 switched-off roles. Kept unchanged: 28 customers, 16 loans, 28 GF accounts (GHS 8,050.00), 7 areas, expenses and budgets. 25 old loan payouts and repayments that went through savings accounts are now cash at the till of that day; till days and vaults were worked out again; a GHS 35,000.00 bank deposit of savings money was removed. The append-only guards were lifted for this one change and are all back (91). Rehearsed twice on a copy with the same result.

## One page for deposits, and the call over report (2026-12-28)

**Asked for by the owner:** one page for loan repayments and GF deposits that finds the customer by account number, and a call over report for cashiers with totals and reversal of wrong entries without a manager's approval.

- New pages `tenant/take_deposit.php` (menu **Deposits**) and `tenant/call_over.php` (**Cash**, then **Call over report**). Shared block `CALLOVER`. Links, menus, task list, dashboard and assistant lead to them.
- `counter.php` stays for paying back GF, and `loan_repay.php` for payments by bank, from the GF and early settlement.
- The rules are in `02_FINANCIAL_POLICIES.md`, section 16. New table `cashier_bankings` (schema 1.3.1).
- Also corrected: the table on **Deposit reconciliation** was laid out wrongly because of a style meant for tick boxes.
- Tests: the new checks are in `tests/guarantee_test.php` (192 checks in all).


## Bank slip, receipts and the accountant's confirmation (2026-12-28)

**Explained by the owner:** credit officers collect at their posts, send the money to the bank (GF and loan repayments), and then bring the receipts for the entries. The entries must be equal to the amount sent to the bank. The accountant considers the figures of every cashier before closing the business day. A first version took the slip only after the entries; it was replaced the same day.

- **Call over report:** the cashier enters the slip first, with GF and loan repayments. **Deposits** shows what is still to enter.
- **Day close:** one table of every cashier, sent to the bank against entered. **Confirm** appears only when both are equal. It posts one journal for each slip: debit bank account, credit till.
- With the three roles, tills and the day do not close before all figures are confirmed.
- The vault stays available for branches that use one.
- Rules: `02_FINANCIAL_POLICIES.md`, section 16. Schema 1.3.3. Tests: `tests/guarantee_test.php`.
- Limit: confirmed figures cannot be undone. Later corrections go through new entries.

### Shared duties of the three roles (2026-12-28, asked for by the owner)

- The General Manager, the accountant and the cashiers all add and edit customers, make loan applications, see the call over report of every cashier, reverse wrong entries of the day and reconcile customer balances.
- The General Manager or the accountant approves loans. Waiting loans stand on the dashboard and at the top of **Approvals**, with a number in the menu, and both get a notice.
- A new loan application finds the customer by name, phone number or account number. Deposits and repayments show picture, area and officer in charge.
- The call over report draws itself again after every entry.
- **Balance check** compares the GF and loan balance with the customer's card and lists the customers that do not match yet.
- Rules: `02_FINANCIAL_POLICIES.md`, section 16. Schema 1.3.4. Tests: `tests/duties_test.php`.

### Simple screens, cash only, and accounts that do not mix (2026-12-28, asked for by the owner)

- **Simpler:** for the three roles the menu has the daily work first and the rest under **More**. A gold **Deposit** button is always at the top for cashiers. Pages show fewer figures and boxes; optional fields, histories and filters are folded. Every page is still listed under **Find a task**, **All pages**.
- **Two accounts in one browser:** each account has its own address and cookie (`tenant/`, then `u2/` to `u5/`, through `.htaccess`). Signing in again no longer replaces the account that is open.
- **KYC** is approved on the page where the documents are added, by any of the three roles, also by the person who added them.
- **Reconcile** lists all GF and loan entries of a customer between two dates.
- **Bank slips are removed.** GF and loan repayments are cash only, received by the cashier or the agent of the customer's area. The accountant confirms the cash of every cashier, and it goes into the vault. This replaces the section **Bank slip, receipts and the accountant's confirmation**.
- Rules: `02_FINANCIAL_POLICIES.md`, section 16. Schema 1.3.5. Tests: `tests/simple_test.php` and `tests/guarantee_test.php`.
- Open question to the owner: what happens when a cashier is really short of cash. Today the day stays open.

### Tills opened by managers, call over of the day, and the colours of the logo (2026-12-28, asked for by the owner)

- [x] With the three roles only the General Manager and the accountant open tills, one by one or all together, on the dashboard or under **Tills**; the server refuses a cashier.
- [x] **Reconcile** has no comparison with the customer's card and no list of open differences.
- [x] The dashboard of a cashier shows the money received today, the till, the customers, what is to be collected and from whom, the last 14 days and the latest entries.
- [x] **Call over** lists all GF and loan repayment entries of the current business day in a table with customer, account and cashier, and a **Reverse** button. It has no date to choose and starts empty after every day close.
- [x] Every page uses the violet and indigo of the KUDIX logo; green, amber and red keep their meaning. The public page has new pictures from a practice institution with invented customers.
- [x] No change to the database; the schema stays 1.3.5.

#

The large purple banner on the cashier's dashboard was replaced, at the owner's request, by one slim white line (`.k-today`): received today, GF deposits, loan repayments, cash in my till, cash confirmed, and whether the till is open.

## Shortages, one rule for all cashiers, and a quieter top (2026-12-28)

- The General Manager can accept missing cash of a cashier with a written reason (**Cash is short** in the call over and the day close). Schema 1.3.6 adds `cashier_bankings.shortage`. Rules: `02_FINANCIAL_POLICIES.md`, section 16.
- Every cashier receives cash from customers of every area.
- The top bar has no standing colour. The item under the pointer turns white. The dashboard no longer repeats what is on the top bar.
- Every page shows the live light with the institution's time, and under it the name and area of the signed-in person.
- The customer profile shows the loan to be paid in red and the GF in green, or in red when it is too low for a loan. The customer's name in the page title is smaller.
- System health compared the tables with version 1.2.0 and so reported them as wrong. It now knows the present version.

#

## Credit history on the customer profile (2026-12-29)

A new tab lists every loan a customer received, running and past, with what was borrowed, repaid and is still owed, and how it was repaid: instalments on time, longest delay, penalties, payments from the GF, new repayment plans and write-offs. It counts facts from the repayment schedules; there is no score, because the owner has set no rule for one. An instalment is on time when it is paid on or before its due date.

## Repayments and GF without approval (2026-12-29)

The owner decided that loan repayments and GF deposits need no approval. With the three roles:

- Cash of any amount is posted when it is saved. The deposit limit of a till is no longer asked for or used; the limit for paying out loans stays.
- Paying a loan from the GF is posted at once, with a reason, and approvers of loans get a notice.
- Such a payment now stands in the call over and among the latest entries as paid from the GF, without cash. It can be reversed there on the same day.
- Fault fixed: the receipt of a loan paid from the GF ended with "Something went wrong".
- Paying GF back to a customer still needs approval. Institutions with wider roles keep their limits and approvals.

## No online access for customers, SMS on birthdays only (2026-12-29)

Ordered by the owner. It replaces the customer portal and phone banking of Phase 13 and the customer messages of Phase 11; the entries about them above are history.

- Removed: the folder `customer_portal`, `webhooks/ussd.php`, `tenant/portal_access.php`, their test suite, and every link, menu entry, help text and plan module for them.
- Customers get an SMS on their birthday and at no other time. `tell_customer()` ends at once for any other event, so no page can send one. **Send SMS**, **SMS reminder**, announcements and the reminder rules are gone. Birthday wishes and bell notices to staff stay, and so do emails to institutions.
- Schema 1.3.7 closes old sign-ins and switches the old texts off. Nothing is deleted.
- The front page shows two sign-ins (institution staff and KUDIX staff) and the three real roles.
- Because of this, a customer also gets no warning when their phone number is changed or a receipt is cancelled. The audit log, the notices to managers and the call over show these.

## Month/year close in the top bar (2026-12-29)

The short menu had no way to **Accounting periods** except **All tasks**. **Month/year close** now stands in the top bar, after **Day close**, for the accountant and the General Manager (first put under **Accounts**, moved at the owner's wish). Find a task and the assistant name the same place. No database change.

## Top bar grouped by category (2026-12-29)

The owner found the top bar of the General Manager and the accountant messy: 13 names side by side. Pages of the same kind now open from one name, and nine names are left (eight for the accountant):

| Name | Opens |
|---|---|
| Dashboard | the page itself |
| Customers | All customers, Reconcile, GF accounts, GF transactions |
| Loans | Loan applications, All loans, Cashiers and PAR, Loan products |
| Cash | Tills, Call over |
| Closing | Day close, Closed days, Month/year close |
| Approvals | the page itself, with the number that waits |
| Accounts, Settings | as before |
| More | Reports, Support, All tasks |

The bar of the cashiers is unchanged. The lists are in `tools/blocks/LAYOUT.php`, chosen by `menu_grouped()`; pages still show only to those with the permission. All tasks and the assistant name the new places. The assistant no longer says that a loan paid from the GF needs approval. No database change.

## See-through hover in the menus (2026-12-29)

At the owner's wish the hover of the top bar and of all dropdowns is a see-through white with white text, no longer solid white with dark text. Only `assets/css/kudix.css` changed.

## Dropdowns in the colour of the top bar (2026-12-29)

At the owner's wish all dropdowns and the list under the search box have the same indigo to violet as the top bar, 70% strong, so the page shimmers through (`--k-sky-clear` in `assets/css/kudix.css`). Before, they took their colour from the page behind them. A fine light line marks the edge, and the GF line in the search list is light green or light red. Clicking another menu while one is open no longer closes it at once (`assets/js/kudix.js`).

## Clear sign-in pages with the KUDIX logo (2026-12-29)

At the owner's wish the two logo circles on the sign-in card are replaced by one KUDIX logo in a light, see-through tone, and the card itself is almost clear, so the background runs through it. This holds for signing in, the forgotten password, the sign-up page of a new administrator, the platform sign-in and the signed-out pages. The logo file is unchanged; `assets/css/kudix.css` draws it light, because its own purple cannot be seen on the purple ground. The institution is named under the logo; its own logo no longer appears before signing in, and the code lookup (`tools/blocks/PLACE.php`) no longer sends it. No database change.

## Payout easy to find (2026-12-29)

The owner did not find the payout on a customer's loan: only the loan's own page had it. While an approved loan waits, the customer's page, its **Accounts** tab, the list of loans and the application now have **Pay out** for those who may do it, and say for the others who can (`tools/blocks/PAYOUT.php`). Everyone who may pay it out gets a notice when it is approved. Who may pay out is unchanged: not the person who approved, nor who applied unless **Rules** allow it. No database change.

## A mark that pops up after an action (2026-12-29)

At the owner's wish the coloured line at the top of the page after an action is gone from all signed-in pages. A green tick pops up in the middle with a few words and goes away by itself. A refusal (red cross), a warning or notice, and any message longer than 130 letters stay until **OK**, so that nobody misses the reason. `show_flash()` and the receipt pages still write the line; `assets/js/kudix.js` turns it into the mark, and without scripts the line is shown. It does not appear again when a page is reloaded. After a deposit the receipts are in **Your entries today**. Sign-in pages keep their messages in the card. No database change.

## Guaranteed fund, two loans at most, numbers that stay ready (2026-12-29)

Four wishes of the owner:

- **GF is now called guaranteed fund** on every page, receipt, report, message and in the assistant, which still understands "GF". Codes inside the program stay (`GF`, `2115`, `is_guarantee_fund`). Schema 1.3.8 renames the standard product, ledger account and role description. Text saved in old entries and the audit log stays as it was written. Earlier sections of this file keep the old name.
- **The figures of loan and guaranteed fund on the customer's profile are smaller** (`.k-worth` in `assets/css/kudix.css`).
- **At most two loans at the same time** (since replaced: one loan at a time), whatever is in the guaranteed fund (`tools/blocks/LOANLIMIT.php`, `LOANS_AT_ONCE`). A loan counts while it waits for payout, runs, is late, or is written off and still owed; an application counts once it is sent for approval; a draft does not. The server checks it when an application is saved, sent and approved, and before the payout. A product may be stricter (no other loan) but not looser. Refinancing takes the place of the old loan only once that is paid off, so a customer with two loans cannot refinance either.
- **Deposit keeps the last two account numbers ready.** The numbers come from the server (this session, else the last entry of this cashier), nothing is kept in the browser. A press marks the last three digits; the customer opens only after they are typed. A full number that nobody has stays in the box to be corrected.

## Group loans, the fee before the loan, transfer of a wrong entry (2026-12-29)

Three wishes of the owner. Schema 1.4.0.

- **Group loans.** `tenant/groups.php` (list, performance, search by group or member), `tenant/group.php` (members, what each owes, add and remove), `tenant/group_apply.php` (an amount for each member), `tenant/group_loan.php` (one decision and one payout for the group). Each member gets an ordinary application and loan, so receipts, statements, arrears and reports work as before. The rules are in `tools/blocks/GROUPS.php`. **Deposit** opens a group as a list of members and saves it in one step.
- **Processing and application fee first.** `tools/blocks/LOANFEES.php`. Taken on **Deposit**, shown on Call over, Reconcile and the profile. The server asks for it when an application is sent, for one person and for a group.
- **Transfer of a wrong entry.** `tenant/transfer.php`, for the General Manager. The old entry is mirrored through a clearing account and entered again in the right account, on the current date.

Chosen by the developer, to be confirmed by the owner: one fee for the group on the total; a returned or withdrawn application frees the fee and a refused one uses it up; any loan of a member stops the group, not only the group's own; loans approved before keep the old deduction.

Tests: `tests/groups_test.php` (new). The other suites give each customer a fee before a loan (`$feePaid` in `tests/bank.php`).

## Pages without boxes (2026-12-29)

Asked for by the owner. No change in the database.

- Every signed-in page except the two dashboards carries `k-flat` on the body: its content stands on the screen itself, without white boxes. The styles are at the end of `assets/css/kudix.css` and only apply on a screen; paper is unchanged.
- The page links under the top bar are gone. For the General Manager and the accountant, **Approvals** stands under **More**, which also shows how many requests wait.
- Menus, the tick after an action and the "Please confirm" box are see-through. The logo of the institution is smaller than the KUDIX logo.
- Call over shows the account number in a column of its own, **Acc number**.
- Notices written before the change of name show "guaranteed fund" too; the stored text is not changed.

## One loan at a time, Excel, SMS from the Super Admin, dark mode (2026-12-29)

Asked for by the owner. Schema 1.5.0 (`tools/upgrade_database.php`, nothing is deleted).

- **One loan at a time** for customers and groups (`tools/blocks/LOANLIMIT.php`, `LOANS_AT_ONCE = 1`). It replaces the limit of two. Refinancing is gone, because it is a second loan. Whoever had two loans keeps them until they are repaid.
- **Lists of the day** on the dashboards, on Deposit and in the call over follow the business date, so they start empty after every day close. Deposit shows **Acc number** in place of the receipt; a press on the number opens the slip. The call over has no receipt column.
- **Excel**: the `EXCEL` block turns the tables of a page into a workbook, with the filters and the reach of the person. `excel_page()` names the rights to download and to view; a file never reaches further than the right to download. The older lists that gave CSV now give Excel through `send_excel()` (CSV above 20,000 rows). Downloads are in `export_logs` and the audit log. The accountant role may now download customers, accounts, transactions, applications and loans.
- **SMS**: one connection for the platform, entered by the Super Admin (`super_admin/sms_settings.php`, stored encrypted in `platform_settings`). The sender is the name of the institution (`sms_name()`, or `tenant_settings.sms_sender` written by the Super Admin). Institutions keep only the choice of messages. Connections for SMS or email that an institution entered itself are no longer used.
- **Password by email**: staff ask with username or email address; the General Manager can send the link. The link is shown on the page only while no mail server is set up. Everyone can record their own address under **My security**, with their password.
- **Top bar**: icons, the same **New** button for every role, and a More menu that holds its entries.
- **Dark mode**: cookie `kudix_theme`, rules inside `@media screen`, so paper stays light. Sign-in pages keep their own look.
- **Assistant**: steps for each task, longer explanations and new topics on lending, bookkeeping and daily work. Its window is clear glass.

Tests: `tests/office_test.php` (new); `tests/sms_test.php` rewritten; the `Browser` of `tests/support.php` reads Excel files.

## Tables in two colours, calendar, transfers by week (2026-12-29)

Asked for by the owner. No change to the database.

- **Entries as ruled tables** (`.k-stripes` in `kudix.css`): light KUDIX violet first, then white, on the dashboards, Deposit, the call over, the table of cashiers (call over and day close) and the transfers. The colours follow the rows that a search leaves visible.
- **Acc number is a link** (`acc_link()` in the `LAYOUT` block) to the account under Reconcile, for people who may see customers and loans. On Deposit it still opens the slip.
- **Icons**: with the mouse on an item its icon turns white and the icon's own colour becomes the background.
- **Assistant**: the head of its window has the solid KUDIX colour; the rest stays clear.
- **Words**: "Loan balance" is "Loan repayment" on the pages.
- **Day close**: a calendar with weekends in red. Changed on 2026-12-30, see the section on the Excel button, hover menus and calendar.
- **Transfers of wrong entries**: the page shows the week of the business date (Monday to Sunday). Reconcile shows every transfer from or to a customer when it was made, or the wrong entry was first made, between the chosen dates. The name of a customer whom the person may not see is left out.

Tests: `groups_test.php`, `day_close_test.php`, `office_test.php`.

## Excel button, menus on hover, pop-up calendar (2026-12-30)

Asked for by the owner after using the practice copy.

- **Excel button**: no longer beside the page title. It is always the last item in the heading line above the list, with one design on every page: green tile, Excel icon, arrow. Pages that had their own list button use the same design.
- **Menus**: the menus of the top bar, New and the account menu open when the mouse is on them and close when it leaves. Keyboard and touch open them by pressing, as before. The keyboard stays in the box a person is typing in.
- **Day close**: no date is chosen by itself. The calendar opens over the page when the mouse is on the date box, or by pressing it, and closes after a choice. Weekends are red; a weekend can be chosen and is then named in red and in the question before closing. Without a date the day is not closed.
- No change to the database.

## Treasury and cash management (2026-12-30)

The owner sent `KUDIX_Treasury_Claude_Agent_Prompt.pdf`. The audit found deposits, withdrawals, loan payouts, tills, sessions and closing counts working. Missing or unsafe were: approval of cash between vault and till, a separate step for sending and receiving, bank slips and the right bank account, vault to vault, reversals, counts of vaults, investigation of differences, one page that shows it all, and reports.

- **Treasury** (menu Cash; General Manager and accountant): what the bank, the vaults and the tills hold, what waits for whom, all transfers with filters, and open differences.
- **Cash transfers**: ask, approve, send, receive, or cancel, reject and reverse, for every way between bank account, vault, till and branch. Nobody approves their own; nobody receives what they sent. The books change once, at the end.
- **Bank**: a movement needs the number, date and picture of the slip, and a second person who compares it. It is booked on the ledger account of that very bank account. Full account numbers show only on the page where the General Manager changes the account.
- **Vaults**: several for each branch, with officer, deputy, limit and status.
- **Counts** of vaults and open tills by note and coin; **cash differences** that are explained, looked into, proposed and decided. The decision makes the entry. KUDIX never touches a salary.
- **Rules**: up to three approvals by kind, branch and amount; a stop for a till with a large open difference; a daily count of vaults. All off until the institution switches them on.
- Eight new reports: branch cash, transfers, bank accounts, vaults, tills, loans paid out from tills, counts, shortages and overages.
- Schema 1.6.0. New suite `tests/treasury_test.php`. The full report with the status of every requirement is in `TREASURY_REPORT.md`.
- Corrected on the way: cash drawn or paid in at the bank was booked on approval, to one general bank account; opening cash is now the only thing that enters a vault without a transfer.
- Tills open on the current business date, also when it is ahead of the calendar; the page names it, and Day close warns before closing a day that has not come yet (changed 2026-12-30, after the owner could not open tills).
- Decided by us, to be confirmed by the owner: "Confirm cash" at the end of the day stays one step, because a second person counts; the officers of a vault are named for information.

## Officers, disbursement record, Vault instead of Treasury, mint (2026-12-30)

Asked for by the owner in one message.

- **Treasury removed.** Compared with the rest of the menu, only the vaults and the cash movements were needed. They are now one simple page, **Vault**, under **Accounts** for the General Manager and the accountant. Asking, approving, sending and receiving, counts, cash differences and reports work as before.
- **Cashier is now Officer** on every page, report, message and in the assistant. The internal role code and column names stay `cashier`. The menu **Cash** stays.
- **Areas**: a new area can get a new officer at once; the page for the account opens with the area ticked. The account is made by the General Manager.
- **Any officer can be chosen** for a customer and for a loan. The lists show every officer with their areas.
- **Disbursement** under **Loans** (`tenant/disbursements.php`, General Manager and accountant): approved loans to pay out, and the record of every payout, compared line by line with the accounting, with totals by till, vault and bank account, print and Excel. A payout asks who received the money and which ID was shown. It can come from the till, a vault or a named bank account.
- The General Manager may pay out a loan that the accountant approved. Who approved or applied still cannot pay out the same loan.
- **Pay off from guaranteed fund** under **Loans**: finishes a loan so that a new one can be made. Also for the General Manager and the accountant. No cash, no approval, a notice to those who approve loans (since replaced: the General Manager must approve).
- **Late customers of an officer**: repayment start and end, loan repayment (principal and interest in one figure, red) and guaranteed fund (green), instead of follow-up, last payment and still to pay. Follow-ups stay on the loan.
- The picture of the receipt was already optional when an expense is entered. The slip of a bank movement is still required.
- **Mint green** instead of violet: logo, icons, bars, buttons, tables, charts, dark mode, printed pages, Excel files and the pictures on the front page.
- Schema 1.7.0. New suite `tests/disburse_test.php`.

## Deposits by managers, guaranteed fund withdrawal, tills close with the day (2026-12-31)
Asked for by the owner after using the practice copy.
- **Fees** count in **Received today** and stand among **My latest entries today** on the officer's dashboard.
- **Guaranteed fund withdrawal** is easy to find, and only for a customer without a loan to pay (checked at request, approval and payment). The General Manager approves; an officer pays from the till, the accountant from the vault.
- **A loan paid from the guaranteed fund** always needs the General Manager. It is one line in the reconciliation of the customer.
- **The General Manager and the accountant take deposits**, each with a till that opens with the first entry. The other person confirms the cash.
- **Reversal in the call over** works until the day is closed, whatever the state of till and vault. After the day close the call over is empty.
- **Officers do not close tills.** Empty tills close with the day; the others are counted by the General Manager or the accountant.
- **PAR** of all officers is open to every officer.
- The live light is red and faster; the business date stands beside it. Loan repayments are red wherever a customer's are shown. **Paid into** is plain text.
- The sign-in page of a browser that is already signed in offers both: go on as that person, or sign in with another account.
- **Late customers (PAR)**: the button **Take repayment** gave way to a column **Principal**, the loan that was given. Both PAR lists fit the screen without scrolling sideways; below 1200 pixels every row becomes a card.
- **Transfer a wrong entry** shows the closed business day: beside the live light, in the lists, and under Reconcile. Money moved twice keeps the first day. The accounting date stays the current business date.
- Schema 1.7.1. New suite `tests/desk_test.php`; `tests/treasury_test.php` no longer depends on the calendar.

### Loan products, pictures, colour, approval of settings, titles (2027-01-01)
- **25 loan products for every institution**, written when it is created. The rate stays empty and is entered on each application.
- **Picture of the customer** is the first part of the form for a new customer.
- **The colour an institution chooses colours everything**: top bar, menus, tables, charts, dark mode and its sign-in page. `theme.php` turns the shades of the style sheets; red, amber and the two logos keep theirs. The platform pages stay sea blue.
- **Every other change under Settings waits for the KUDIX team** (new page **Change requests**). Rules, branches, areas and staff are outside this.
- **Title of the customer** is chosen from a list of more than 100.
- Schema 1.7.9. New suite `tests/starter_test.php`.

### Changes asked for by the owner on 2027-01-01
- **No agents any more; officers do that work.** Eight pages, the role, the rights and six empty tables are gone. What the phase reports below say about agents is history. Schema 1.7.8.
- **Staff get their sign-in from the General Manager**: the email address of the institution, one of the person's names as username and a password. At the first sign-in the person chooses their own, so that a posted entry stays proof of who made it.
- **One role must be chosen** for new staff, and only its pages open. ID type and ID number are required for new staff, the passport picture is optional. Staff from before show "Not recorded" until the ID is entered.
- **Everybody changes their password every three months**, the KUDIX team too. An institution can choose a shorter time, not a longer one.
- **Approvals** stand on the first level of the top bar with the number that waits, and only on their own page, no longer on the dashboard.
- **Payslips from a month to a month**, one sheet for each person with a total, under Salaries.
- **The Excel file of late customers is made for paper**: number, customer, account number, phone, address, guarantor, days late, overdue, loan repayment and guaranteed fund (with the officer when the list is of everybody), on A4 across, one page wide. The page itself did not change.
- **The KUDIX assistant closes on a click outside its box.**
- New suites `tests/staff_test.php` and `tests/tills_test.php`; `tests/agents_test.php` is gone.

### Changes asked for by the owner on 2026-12-31, second part
- **PAR** is two ruled tables, **Officers** and **Late customers**, with one fact in each column and a line of totals. Later on 2026-12-31 made smaller at the owner's wish: one line of headings and one line for each row. Officers: loans, customers late, principal owed, overdue, PAR 30. Late customers: account number, days late, start, end, principal, loan repayment, guaranteed fund. Then, also at the owner's wish, the categories of days late (1-7, 8-30, 31-60, 61-90, over 90) came onto both views, with PAR 1, PAR 90, phone and overdue, in columns as narrow as their figures. Officer, address, guarantors, second phone and longest delay are in the Excel files.
- **Every list to choose an officer, an area or a branch has all of them**, also officers without a loan or payout. PAR has all three lists, the call over has the officer list, and long filter bars no longer hide these lists under **More filters**.
- **Loan repayments are red in the dashboard charts**, in light and dark mode.
- **A reversed entry leaves the call over page.** It stays in the books, on the receipt and in the account of the customer.
- **Only the General Manager pays guaranteed fund back to customers**, at once, from a vault or their own till. Schema 1.7.2 moves the right.
- **Add customer** is arranged in parts, always four boxes in a line, two on a tablet and one on a phone. The edit form of a customer uses the same parts.
- **Codes, duplicates and headings** (2027-01-01). Institution codes are given automatically (100, 200, 300 …; `next_institution_code()` in `tools/blocks/PROVISION.php`). One phone number, email address and ID number for one customer (`only_one_customer()` in `tools/blocks/CUSTOMERS.php`; people are compared with people, groups and organisations with each other), for one staff member (`own_id()` in `tenant/staff_member.php`) and, with registration and licence number, for one institution. Table headings stay in view while a list moves (`k-still` and `k-roll`, set by `assets/js/kudix.js`). The provider page no longer stops at an entry of a kind that is not used any more. No change to the database.
- **Closed days** (`tenant/closed_days.php`, Closing menu, 2027-01-01). One line for each closed day: guaranteed fund deposits, loan repayments, fees, loans paid out, expenses, shortage, overage and the vaults at the end of the day. A day opens with its entries, its vaults and the cash handed in. Money of a wrong entry that was moved later counts on the day on which the cash came in. An entry taken back on a later day is not in the list; a line names the amount. No change to the database.
- **Salaries** (`tenant/salaries.php`, Accounts menu of the accountant and the General Manager). Each staff member is on the list once with the monthly pay; SSNIT and tax are typed. A month is sent for approval as one expense for each branch, approved by the General Manager, paid by the accountant from the bank or a vault, and each person then has a payslip. Nobody enters their own salary. Schema 1.7.7, `tests/salaries_test.php`.
- **Loans are paid out only by the accountant or the General Manager**, never by officers. The last approver does not pay out; who entered the application may. Schema 1.7.6.
- **Loan approval**: the person who submitted or assessed an application may approve it, as long as somebody else made it. Who made it cannot approve it and no longer sees the button. Group loans already worked this way.
- **Contact form** on About KUDIX (`index.php`, received by `webhooks/contact.php`). Every message is kept under **Support, Contact messages** (`super_admin/contact_messages.php`) and emailed to the address entered there. Visitors need no sign-in; limits on the number of messages, a hidden field and a check of the sending website keep programs out. It is the only form without a session token, because its receiver opens no session; `tests/security_test.php` checks that. Schema 1.7.3, block `CONTACT`, suite `tests/contact_test.php`. Not yet tried with a real mail server. Later on 2026-12-31 made compact at the owner's wish, and the name of the institution is required.
- **A reversed entry is shown nowhere.** The entry and its correction are left out of every list, statement, search, report, Excel file and receipt; an old link says that the entry was reversed (`hide_reversed()` in block `FORMS`). Nothing is deleted, and balances still count both. The audit log and the notices to managers are the only places that tell of a reversal. Requests for a reversal are visible until they are decided.
- **A loan paid from the guaranteed fund is not in the call over**, on the officer dashboard or on Deposit. It stands under Reconcile of the customer, and is reversed on the same day from its receipt.
- **The interest rate can be entered on the loan application.** A loan product with an empty rate asks for it on each application, for one person and for a group. The form works out the interest and the whole amount to pay back while typing; the decision page, agreement, schedule and statement use that rate. In the practice institution the products Business, Market trader, Salary, Group solidarity and Farm season have an empty rate since then, and School fees loan, Emergency loan and Asset loan were added. Running loans keep their rates. Schema 1.7.4, tests in `tests/rates_test.php`.
- **The length of a loan fills itself in.** The application has a number of months. The date of application gives the repayment start date (14 days later), and the months give the end date and the instalments; each follows when another is changed. **Can pay each time** finds the smallest number of instalments that covers the loan and its interest. The months are shown on the application and the group loan. Loan products have no smallest or largest amount. Schema 1.7.5, `tests/terms_test.php`. The practice institution has 25 loan products known in Ghana; their months are starting values of the developer, not a policy.
- **Daily repayments leave out Saturdays and Sundays.** 1 month is 22 instalments, 3 months are 65. Daily loans paid out before keep their schedule.
- **Flat interest for every loan product** of the practice institution: amount × rate × number of months. Loans already paid out keep their method.
- **Months and instalments:** a loan repaid once shows one instalment; a line under the box says how often the customer pays.
- **Sea blue and white** instead of mint green: logo, icons, bars, buttons, tables, charts, dark mode, printed pages, Excel files and the pictures on the front page. Green is left only where the guaranteed fund is enough, red for warnings.

### Security review (2027-01-01, asked for by the owner)

- **Found and closed:** the folder `.git` could be read over the web by anyone who can reach this computer, and with it the whole program and its history. It holds no passwords, keys or customer records. `.htaccess` now answers 404 for every hidden file and folder, except `/.well-known/`, which https certificates need.
- **Read again without a finding:** sign-in, sessions, roles, staff, settings and their approval, uploads and downloads, import, deposits, transfers, call over, vault, tills, loans, salaries, connections, webhooks, platform team and support access. Pages not read line by line were tried automatically.
- **New checks:** hidden folders (`tests/security_test.php`); code typed into every address field of every page (`tests/isolation_test.php`).
- **Left to the owner, because they belong to XAMPP and Windows and need a restart:** a password for the MySQL account `root`, MySQL for this computer only, https, no error texts from PHP, no version numbers from Apache. See `SETUP_SECURITY.md`, section 10. Two-factor sign-in is ready but nobody uses it yet.

### Warning for very large amounts (2027-01-01, asked for by the owner)

- When one typed amount is above the limit, a window shows it in figures and in words before it is saved. Nothing is blocked and no approval is added. It covers deposits, loans, payouts, expenses, salaries, other income, cash transfers, moved entries, journals and savings.
- The limit is under **Rules**, **Large amounts** (`amount.warn`). It starts at 10,000, which is my starting value, not the owner's. Empty means no warning.
- It is a question to the person who types, shown by `assets/js/kudix.js`, and not a control: see `large_mark()` in `tools/blocks/LAYOUT.php` for the pages. Counts of cash are left out, because a wrong count already shows as a difference.

### The mark after an action (2027-01-01, asked for by the owner)

- The mark has no background, blur or border any more (`.k-mark` in `assets/css/kudix.css`). A soft edge in the colour of the page keeps its words readable. Refusals and warnings stay until **OK**, and the page behind them fades.

## Known issues and limits

- Cashiers can reverse their own entries of the day without approval, as the owner asked. Someone could take cash, print a receipt and then reverse the entry. The notice, the message to the customer, and the audit log are what reveals it. Since 2026-12-31 a reversed entry is no longer on the call over page, so the General Manager should read the notices about reversals every day.

- GF: the percentage in the practice copy (10%) is an example, not a policy. The owner has to set it (Q18).
- Report lists, message settings and account lists still name susu, fixed deposits, agents and collectors, though the practice copy has no such records.

- Plan limits block a move to a smaller plan. Branch, staff and customer limits are enforced.
- Subscription payments are entered by hand; there is no online collection.
- Plan changes have no part-period charge or refund.
- Renewals and expiries depend on the daily job being scheduled.
- Institutions get emails only after the owner has entered a mail server, and only at the one address in their profile. Whether an email reached the inbox is not known; KUDIX sees only that the mail server accepted it.
- Birthday wishes need the messages job. Staff get one only after their date of birth is entered. Joint, group and business customers have none.
- **No provider has been tried for real.** MTN, Paystack, Telecel Cash, AT Money, SMS, email and USSD were tested against stand-ins on this computer. Each needs the owner's agreement, keys and a test in the provider's own test environment. For Telecel Cash and AT Money no public technical documents were found, so their connection is filled in from the merchant's contract.
- Payments: a customer cannot start a payment from the portal; staff start it. Card payments on a Paystack page are not offered.
- Reports open on screen, as Excel, as CSV and in print. A PDF is made with the browser's **Save as PDF**, not by the server.
- Financial statements add up the whole ledger each time: about 1.5 seconds for 200,000 ledger lines on this computer, and longer in step with the ledger. Before an institution reaches about a million lines, closed months should get stored totals. That needs a new table and the owner's approval.
- Closing a day takes longer in step with the number of running loans and accounts. The web server must allow a page to run for several minutes.
- The speed test used one computer and one person at a time; a test on the real server belongs to Phase 15.
- Reports are not regulatory returns, and no tax is calculated, until Q16 is answered.
- Backup copies to another building are not made by KUDIX. Up to one day of work can be lost unless backups are made more often.
- Excel import covers customers, accounting entries and bank statements. Opening savings and loan balances are not imported; the owner has to decide how they enter the books.
- Old `.xls` files and files with a password must be saved again as `.xlsx`. Files were tested with 12 workbooks supplied with Microsoft Office; saving a filled-in template from Excel itself could not be tested, because Excel on this computer is not activated.
- Without a mail server, development writes messages to a private folder and production cannot send password links. The General Manager then sees the link and passes it on.
- SMS under the name of an institution has not been tried with a real provider. A name that the provider has not approved may be refused or replaced.
- Two-factor setup uses a typed key; there is no QR code.
- The business date moves only when someone closes the day; it is not automatic.
- Suspending a branch stops new customers, accounts and till openings there. A till already open can finish its day.
- No standard role can freeze, hold, close or charge accounts, or export banking records; an administrator adds those permissions.
- Savings: no overdraft, no interest on average balances, no signature images, no moving a customer to another branch.
- Susu: whole contributions only; no offline collecting; no part payouts; no joint or group accounts. A payment made at the branch needs a till and an extra permission.
- A collector who has lost all their cash cannot record a handover of zero. An accountant records the loss under **Shortages and overages**, and it needs approval.
- Without the AI key the assistant matches words; it does not understand every sentence, and it answers in English only. When unsure it offers the nearest questions or says that it does not know.
- General questions depend on the internet connection, on the owner's Claude account and its credit, and have not been tried against the real service. An AI answer can be wrong; the window says so. Names that are not customers, short names and private facts typed in other words are not taken out of a question.
- The AI does not see records, so it cannot answer a question that mixes both, such as "write a reminder with the exact amount Ama owes". The figure and the letter are two questions.
- Loans: a write-off cannot be reversed. The loan agreement prints the figures; its legal wording must come from the institution.
- Approvals other than loan applications and cash transfers have one level.
- Treasury: KUDIX does not speak to a bank. A bank movement is confirmed by a person who compares the slip, and later by the bank statement. The officers of a vault are named for information; who may act follows the role.
- Accounting: by default only accountants approve entries, so an institution needs two of them or a changed role.
- Accounting: bank statements are imported as Excel or CSV, not PDF. Provisions use the days late on the current business date and cannot be prepared for a past date.
- Accounting: a closed month cannot be opened again. Automatic entries are corrected through their own transaction. One currency only; no cost centres, no asset register.
- Statements follow the chart of accounts and are not a regulatory return; regulatory reports depend on Q16.
- Till counts list Ghana cedi notes and coins only. Date fields follow the browser's language setting.
- Sessions, uploads and logs are on one server's disk; several web servers would need shared storage.
- Account balances are updated by application code. They are compared with the ledger at each day close and under **Reconciliations**.
- PHP `gd` is disabled on this computer. Logos and photos can be uploaded all the same; without `gd` there are no small copies for lists.
- CSV files carry no logos, because the format holds only text. Printed pages, PDFs and Excel files do.

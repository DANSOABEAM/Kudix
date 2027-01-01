# KUDIX: Database Design Plan

Status: **implemented** in `database/database.sql`, now at schema version 1.3.5. The SQL file is the authority if the two differ.

## 1. Conventions

- InnoDB, `utf8mb4_unicode_ci`, `BIGINT UNSIGNED` primary keys, UTC timestamps. Business dates are separate `DATE` columns.
- Every table marked **T** has `tenant_id NOT NULL`. Those referenced by other tables also have `UNIQUE (tenant_id, id)` as the target for composite foreign keys.
- **B** means the table also has `branch_id`.
- **I** means immutable once posted, protected by triggers.
- Numbers visible to users are unique per tenant, for example `UNIQUE (tenant_id, account_number)`.
- Foreign keys to financial history use `ON DELETE RESTRICT`. Records are archived by status, not deleted.
- Indexes start with `tenant_id`, followed by the usual filters: branch, status and date.

## 2. Core relationships

```mermaid
erDiagram
  tenants ||--o{ branches : has
  tenants ||--o{ subscriptions : has
  tenants ||--o{ users : employs
  users ||--o{ user_roles : holds
  roles ||--o{ user_roles : assigned
  roles ||--o{ role_permissions : grants
  permissions ||--o{ role_permissions : in
  branches ||--o{ customers : serves
  customers ||--o{ customer_documents : provides
  customers ||--o{ savings_accounts : owns
  savings_products ||--o{ savings_accounts : defines
  savings_accounts ||--o{ savings_transactions : records
  customers ||--o{ susu_accounts : owns
  susu_accounts ||--o{ susu_collections : receives
  customers ||--o{ loan_applications : submits
  loan_applications ||--o| loans : becomes
  loans ||--o{ loan_schedules : has
  loans ||--o{ loan_repayments : receives
  loan_repayments ||--o{ loan_repayment_allocations : splits
  tellers ||--o{ teller_sessions : opens
  teller_sessions ||--o{ cash_transactions : records
  journal_entries ||--|{ journal_lines : contains
  gl_accounts ||--o{ journal_lines : classifies
  financial_periods ||--o{ journal_entries : contains
  savings_transactions }o--|| journal_entries : posts
  loan_repayments }o--|| journal_entries : posts
  cash_transactions }o--|| journal_entries : posts
```

## 3. Tables

### Platform and billing
| Table | Purpose | Marks |
|---|---|---|
| `platform_admins` | Platform staff accounts | |
| `platform_roles` | Platform role definitions | |
| `platform_role_permissions` | Permissions held by platform roles | |
| `platform_settings` | Global settings | |
| `announcements` | Notices to tenants | |
| `contact_messages` | Messages from the contact form on About KUDIX: name, phone, email, subject, text, who answered, and whether it was emailed to the owner (since 1.7.3) | |
| `institution_emails` | Emails from KUDIX to an institution: text, address, status, the answer of the mail server (since 1.2.0) | **T** |
| `tenants` | Institutions, codes and lifecycle status | |
| `tenant_settings` | Locale, branding, policies, business date | T |
| `subscription_plans` | Plans and prices | |
| `plan_limits` | Limits and enabled modules per plan | |
| `subscriptions` | Tenant plan, trial, grace and renewal dates | T |
| `subscription_invoices` | Platform invoices | T |
| `subscription_payments` | Payments to KUDIX | T I |
| `support_tickets` | Support requests | T |
| `support_ticket_messages` | Ticket conversation | T |
| `support_access_grants` | Approved, time-limited support access | T |

### Identity, security and control
| Table | Purpose | Marks |
|---|---|---|
| `users` | Tenant staff and collectors, with the ID card and the path of the passport picture | T |
| `permissions` | System permission list | |
| `roles` | Tenant roles copied from templates | T |
| `role_permissions` | Permissions held by roles | T |
| `user_roles` | Role assignments and scope | T |
| `user_branches` | Permitted branches | T |
| `customer_portal_users` | Earlier customer logins, all closed; kept as history | T |
| `auth_sessions` | Active, revocable sessions for all portals | |
| `auth_tokens` | Hashed reset and invitation tokens | |
| `auth_two_factor` | Encrypted 2FA secrets and hashed recovery codes | |
| `login_attempts` | Login history and rate limiting | |
| `approval_policies` | Approval rules by action, amount and branch | T |
| `approval_requests` | Maker-checker requests | T B |
| `approval_decisions` | Decision at each step | T I |
| `idempotency_keys` | Prevents duplicate actions; stores request hash and result | T |
| `number_sequences` | Customer, account, loan and receipt numbers | T |
| `audit_logs` | Append-only audit events | I |
| `job_runs` | Scheduled task history | |

`audit_logs.tenant_id` is empty only for platform-level events. The login tables use an account type because they serve three separate user tables.

### Branches and customers
| Table | Purpose | Marks |
|---|---|---|
| `branches` | Branches and operating settings | T |
| `customers` | Common details for every customer type | T B |
| `customer_individuals` | Personal, Ghana Card and occupation details | T |
| `customer_corporates` | Registration details of organisations | T |
| `customer_addresses` | Addresses, including GhanaPost GPS | T |
| `customer_contacts` | Next of kin and emergency contacts | T |
| `customer_members` | Members of joint and group customers | T |
| `customer_documents` | KYC file details and review status | T |
| `customer_kyc_reviews` | KYC decisions | T I |
| `customer_consents` | Privacy and messaging consent history | T I |
| `customer_notes` | Staff notes | T |

### Savings and Susu
| Table | Purpose | Marks |
|---|---|---|
| `savings_products` | Limits, interest and dormancy rules | T |
| `product_branches` | Branch availability for savings, Susu, loan and fixed-deposit products | T |
| `fee_definitions` | Fees with effective dates | T |
| `savings_accounts` | Accounts, balance, held amount and status | T B |
| `savings_account_signatories` | Signing rules for joint and group accounts | T |
| `savings_account_events` | Freeze, close and other status history | T I |
| `savings_holds` | Amounts reserved or blocked | T |
| `savings_transactions` | Account movements and running balance | T B I |
| `savings_interest_accruals` | One accrual per account and day | T I |
| `savings_schedules` | Expected recurring contributions | T |
| `susu_products` | Cycle and commission rules | T |
| `susu_accounts` | Susu accounts and assigned route | T B |
| `susu_schedules` | Expected contributions | T |
| `susu_collections` | Amounts collected and receipts | T B I |
| `susu_payouts` | Cycle payouts and commission | T B I |
| `collection_routes` | Areas, collection days and targets | T B |
| `collector_assignments` | Collector and route history | T |
| `collector_remittances` | Cash handed to tellers | T B I |

### Lending
| Table | Purpose | Marks |
|---|---|---|
| `loan_products` | Amount, term, interest, penalty and allocation rules | T |
| `loan_product_stages` | Approval stages and limits | T |
| `loan_applications` | Request, purpose, income and status | T B |
| `loan_application_members` | Shares in a group loan | T |
| `loan_assessments` | Affordability and credit assessment | T |
| `loan_approvals` | Decision at each stage | T I |
| `loan_documents` | Supporting documents | T |
| `loan_guarantors` | Guarantors and commitments | T |
| `loan_collateral` | Security and release status | T |
| `loan_collateral_valuations` | Valuation history | T |
| `loans` | Contract, copied rules, balances and status | T B |
| `loan_disbursements` | Money released | T B I |
| `loan_schedules` | Schedule versions | T |
| `loan_schedule_items` | Instalments by component | T |
| `loan_repayments` | Payments received | T B I |
| `loan_repayment_allocations` | Payment split by instalment and component | T I |
| `loan_charges` | Fees and penalties charged | T I |
| `loan_interest_accruals` | One accrual per loan and day | T I |
| `loan_restructures` | Reschedule, restructure and refinance events | T |
| `loan_write_offs` | Write-offs | T I |
| `loan_recovery_actions` | Follow-ups, promises and recoveries | T |
| `loan_provision_rules` | Classification bands with effective dates | T |
| `loan_provisions` | Period-end provision results | T I |

### Cash
| Table | Purpose | Marks |
|---|---|---|
| `cash_accounts` | Vaults, tills and collector cash | T B |
| `tellers` | Teller profiles and limits | T B |
| `teller_sessions` | Opening, counted and closing amounts | T B |
| `teller_cash_counts` | Count by denomination | T |
| `teller_exceptions` | Authorised shortages and overages | T I |
| `cash_transactions` | All cash movements | T B I |
| `cash_transfers` | Transfers between bank accounts, vaults and tills, with each step and its person | T B |
| `cash_counts` | Counts of vaults and tills, with what should have been there | T B I |
| `cash_count_lines` | Notes and coins of a count | T I |
| `cash_cases` | Shortages and overages that are looked into | T B |
| `cash_case_notes` | What was explained, found, proposed and decided | T I |

### Accounting, expenses and fixed deposits
| Table | Purpose | Marks |
|---|---|---|
| `gl_accounts` | Chart of accounts and hierarchy | T |
| `gl_mappings` | Accounts by event, product and branch | T |
| `financial_periods` | Open, closing and closed periods | T |
| `journal_entries` | Journal headers, source and reversal link | T B I |
| `journal_lines` | Debits and credits with branch | T B I |
| `bank_accounts` | Institution bank accounts | T |
| `bank_statement_lines` | Imported statement lines | T |
| `reconciliations` | Bank, provider and sub-ledger checks | T |
| `reconciliation_items` | Matches and differences | T |
| `expense_categories` | Expense types | T |
| `vendors` | Suppliers | T |
| `expenses` | Requests, approval and payment | T B |
| `recurring_expenses` | Recurring expense templates | T B |
| `other_income` | Non-operational income | T B |
| `budgets` | Budget headers | T |
| `budget_lines` | Amounts by account, branch and month | T |
| `fixed_deposit_products` | Term, rate and early-withdrawal rules | T |
| `fixed_deposits` | Deposits, maturity and instructions | T B |
| `fixed_deposit_events` | Opening, accrual, payout, renewal and break | T I |

### Integrations and communication
| Table | Purpose | Marks |
|---|---|---|
| `payment_providers` | Supported provider list | |
| `tenant_integrations` | Encrypted tenant provider settings | T |
| `payment_transactions` | Provider payments and status | T |
| `payment_status_history` | Each verified status change | T I |
| `webhook_events` | Received callbacks and results | |
| `ussd_sessions` | Earlier phone banking sessions; no longer used | T |
| `message_templates` | SMS and email templates | T |
| `message_logs` | Queue, delivery result and retries | T |
| `notifications` | In-app notices | T |
| `export_logs` | Who exported what, and when | T I |

`webhook_events.tenant_id` is empty until the callback has been authenticated and matched.

### Added during Phase 2
| Table | Reason |
|---|---|
| `schema_versions` | Records which schema version is installed |
| `role_templates`, `role_template_permissions` | Hold the system roles until a tenant is created |
| `gl_account_templates` | Holds the starter chart of accounts |
| `gl_mapping_keys` | Lists the accounting events that each tenant must map |
| `tenant_parameters` | Versioned tax, regulatory and policy values with effective dates |

### Changed in version 1.1.0 (Phases 11 to 13)
| Change | Reason |
|---|---|
| `customer_portal_users.pin_hash`, `.pin_failed` | PIN for phone banking, kept only as a hash, and the count of wrong ones |
| Index on `ussd_sessions` by phone number and time | Limits how often one number may start a session |
| Starting permissions of six standard roles | Fixed deposits, budgets and payments; only for institutions registered from then on |

All other tables these phases use were designed in Phase 2. `tools/upgrade_database.php` brings a 1.0.0 database to 1.1.0.

### Changed in version 1.2.0 (messages)
| Change | Reason |
|---|---|
| Table `institution_emails` | Emails about the plan, the account, support, staff and announcements. Written together with the event, sent by the messages job, each event once (`dedupe_key`) |
| `users.date_of_birth` | Birthday wishes to staff; may be empty |
| New rows in `message_templates` when an institution already uses SMS | Switches on the new messages, except those about frozen accounts and held amounts |

The mail server and the switches for institution emails are rows in `platform_settings`; the server's password is stored encrypted.

### Changed in version 1.3.0 (guaranteed fund, areas, reconciliation)
| Change | Reason |
|---|---|
| Table `areas` | The areas of an institution, each with a branch and an officer |
| Table `customer_guarantors` | The guarantor of a customer with picture, ID, phone, work and address |
| Table `deposit_reconciliations` | Who checked a guaranteed fund deposit or a loan repayment, with the result. Rows cannot be changed or removed |
| `customers.loan_account_number`, `customers.area_id` | The loan repayment account number and the area |
| `savings_products.is_guarantee_fund` | Marks the one guaranteed fund product of an institution |
| `loan_products.gf_percent`; guaranteed fund share, dates, area and repayment frequency on `loan_applications` | The guaranteed fund rule, and what was agreed when the application was sent |
| Three standard roles in place of thirteen | For institutions registered from then on |

### Changed in version 1.3.1 (call over report)
| Change | Reason |
|---|---|
| Table `cashier_bankings` | What each officer sent to the bank for a day |

### Changed in version 1.3.2 (cash sent to the bank)
| Change | Reason |
|---|---|
| `cashier_bankings`: number, till, bank account, slip file, status, journal, who decided and when | The accountant receives the slip; then the cash leaves the till. A row can go once from waiting to received, refused or cancelled; nothing else changes and no row is removed |

### Changed in version 1.3.3 (bank slip before the receipts)
| Change | Reason |
|---|---|
| `cashier_bankings.gf_amount`, `loan_amount` | What the slip contains, to compare with the entries. Together they are the amount |

### Changed in version 1.3.4 (shared duties, customer balances)
| Change | Reason |
|---|---|
| Table `balance_checks` | The guaranteed fund and loan balance on a customer's card beside those in the system, with the result. Rows cannot be changed or removed |
| More permissions for the roles General Manager and Accountant | Both make loan applications and reverse wrong entries; the accountant also adds customers and approves loans |
| Approval stages of the General Manager are open to everyone who may approve loans | So that the accountant can approve too |

### Changed in version 1.3.5 (cash only, agents of areas, KYC by anyone)
| Change | Reason |
|---|---|
| `areas.agent_user_id` | A second person who may receive the cash of customers in the area |
| `cashier_bankings` now records cash handed in | No column changed. Rows are written once, as received, with the journal from till to vault. Bank account and slip stay empty; older rows keep theirs |
| `kyc.review` for the roles Accountant and Officer | KYC is approved on the page where the documents are added |

### Changed in version 1.3.6 (missing cash)
| Change | Reason |
|---|---|
| `cashier_bankings.shortage` | The part of the cash that was missing and accepted by the General Manager. It needs a reason in `decision_note` and cannot be changed afterwards |

### Changed in version 1.3.7 (no online access, birthday SMS only)
| Change | Reason |
|---|---|
| Customer logins `archived`, their sessions and codes ended | Customers have no online access |
| Plan modules `customer_portal` and `ussd` off, USSD provider off | They are no longer offered |
| All message templates off except `customer.birthday` and `staff.birthday` | Customers get an SMS on their birthday only |

No table or column changed.

### Changed in version 1.3.8 (guaranteed fund)
| Change | Reason |
|---|---|
| Standard names in `savings_products`, `gl_accounts`, `gl_account_templates`, `roles`, `role_templates` | The guarantee fund (GF) is called guaranteed fund. Codes such as `GF` and `2115` stay |

No table or column changed.

### Changed in version 1.4.0 (group loans, fees first, transfers)
| Change | Reason |
|---|---|
| Table `group_loans`; `loan_applications.group_loan_id` | One application of a group, with an ordinary application and loan for each member who borrows |
| Table `loan_fee_payments` | The processing and application fee, received before the application. Posted rows cannot be changed or removed |
| `fee_required` and `fee_used` on `loan_applications` and `group_loans` | How much of the paid fee an application uses. Empty `fee_required`: not asked yet |
| Collection `before_application` in `fee_definitions` | The fee is not taken from the loan |
| Table `fund_transfers`; method `transfer` in `loan_repayments`; mapping `transfer.clearing` (account 1350) | Money of a wrong entry that was moved to the right account. The clearing account ends at nothing after every transfer |
| `cashier_bankings.fee_amount` | Fees are part of the cash that an officer hands in |
| Permission `fund_transfers.create` | For the General Manager alone |
| `idempotency_keys.result_reference` holds 4,000 characters | One sheet of a group has a receipt for each member |

### Changed in version 1.5.0 (SMS for every institution)
| Change | Reason |
|---|---|
| `tenant_settings.sms_sender` | The name of the institution on an SMS, at most 11 characters. Empty: KUDIX shortens the institution's name |
| Platform settings `sms_gateway` (encrypted) and `sms_on` | The Super Admin sets SMS up once. Connections of kind SMS and email in `tenant_integrations` are switched off and no longer used |

### Changed in version 1.6.0 (Treasury)
| Change | Reason |
|---|---|
| `cash_transfers`: kinds for every way between bank, vault and till; states pending approval, approved, dispatched, posted, rejected, cancelled, reversed; purpose, approver, sender, carrier, receiver, bank slip, who closed it and why | One record for the whole way of a transfer. A trigger allows only the valid next state, and refuses a receiver who sent the cash or added the slip |
| `bank_accounts.branch_id` | A bank account may belong to one branch. Empty: all branches use it |
| `cash_accounts.deputy_user_id` | A second officer of a vault, beside `custodian_user_id` |
| Tables `cash_counts` and `cash_count_lines` | Counts during the day. Rows cannot be changed or removed |
| Tables `cash_cases` and `cash_case_notes` | Every difference is explained, looked into and decided. Notes cannot be changed or removed |
| Rules `cash.case_stop` and `cash.vault_count` | Off until an institution switches them on |
| `approval_policies` is now used | Up to three approvals for a kind of transfer, by branch and amount. Empty: one approval |
| Existing rows | A transfer that was on its way becomes `approved`; shortages and overages that nobody has cleared become open cases |

### Changed in version 1.7.0 (disbursement record)
| Change | Reason |
|---|---|
| `loan_disbursements`: `cash_account_id`, `bank_account_id`, `bank_reference` | The till, vault or bank account that the money left, to compare with the accounting and the bank statement |
| `loan_disbursements`: `officer_user_id`, `received_by`, `received_id` | The officer in charge on that day, who took the money and the ID that was shown |
| Trigger `trg_loan_disbursements_bu` | A posted record allows only the step to `reversed` |
| Older payouts | Till, bank account, reference and officer are filled in from the entries that exist. Who received the money stays empty, because nobody wrote it down |
| Role template General Manager gets `loans.disburse` | To pay out loans that somebody else approved |
| The role `cashier` is now called **Officer** | Only the name changed. The code `cashier` and columns such as `cashier_user_id` stay |

### Changed in version 1.7.1 (deposits by managers, tills close with the day)
| Change | Reason |
|---|---|
| `cashier_bankings`: the checks on amounts allow a row where all amounts are negative or zero | An entry reversed after its cash was confirmed takes the cash out of the vault again. Mixed signs stay refused, and rows still cannot be changed or removed |
| Role templates and existing roles of institutions with the three roles | General Manager and accountant may take deposits and loan repayments; the accountant may enter and pay guaranteed fund withdrawals; officers no longer close tills. Other institutions keep their roles |

### Changed in version 1.7.2 (guaranteed fund paid back by the General Manager only)
| Change | Reason |
|---|---|
| The right `savings_transactions.withdraw` belongs to the General Manager alone, in the role templates and in existing institutions with the three roles | The owner decided that nobody else pays guaranteed fund back to customers. Institutions with wider roles keep theirs. No table changes |

### Changed in version 1.7.3 (contact form)
| Change | Reason |
|---|---|
| Table `contact_messages` | A message of a visitor is kept first and emailed afterwards, so none is lost without a mail server. It belongs to the platform, not to an institution. The sender's address on the network is kept to limit the number of messages. Rows may be deleted; the audit log then keeps only that it happened |

### Changed in version 1.7.4 (interest rate on the application)
| Change | Reason |
|---|---|
| `loan_products.interest_rate` may be empty | An empty rate means that the rate is entered on each application |
| `loan_applications.interest_rate` | The rate entered on the application. Written for every application at approval, so that it shows the rate it was approved with. Existing applications get the rate of their loan |

### Changed in version 1.7.7 (salaries)

| Change | Why |
|---|---|
| New table `staff_pay` | Present monthly pay of each staff member, with or without a sign-in. Amounts are typed |
| New table `salary_lines`, append-only | What each person was paid for a month. The money itself is one row in `expenses` for each branch, so approval, payment, reversal and accounting entry are those of an expense |
| Permissions `salaries.view` and `salaries.edit` | For the accountant and the General Manager only |

### Changed in version 1.7.9 (changes of settings wait for approval)

| Change | Why |
|---|---|
| New table `institution_changes` | What an institution asks to change under **Settings**: part, old and new values, who asked, who decided, reason. One waiting request for each part (unique key on `open_section`); a decided one cannot be changed, and none can be deleted (triggers) |

No table changed for the loan products of new institutions; they are written when the institution is created.

### Changed in version 1.7.8 (officers instead of agents, sign-in of staff)

| Change | Why |
|---|---|
| `agents`, `agent_wallets`, `agent_transactions`, `agent_commission_rules`, `agent_commissions`, `agent_settlements` removed | Officers do this work. The upgrade removes the tables only when all six are empty, so no record is ever lost |
| `areas.agent_user_id`, the role and the rights of agents, their plan limit, approval rules, posting rules and GL accounts 1170, 2250, 2260 and 5130 removed | The same. Somebody who had the role Agent becomes an officer |
| `users.id_type`, `users.id_number` | ID card of every staff member. Both or neither (`ck_users_id`); required for new staff |
| `users.photo_path` | Passport picture, kept outside the web folder |
| `tenant_settings.password_expiry_days` starts at 90; 0 and more than 90 became 90 | Everybody changes their password every three months |
| An empty `password_changed_at` was set to the day of the upgrade | The three months need a first day |

Version 1.7.6 only removed `loans.disburse` from the role Officer.

### Changed in version 1.7.5 (length of a loan)
| Change | Reason |
|---|---|
| `loan_products.min_amount`, `max_amount` and the check `ck_loan_products_amount` removed | Loan products have no smallest and largest amount |
| `loan_products.first_repayment_days` | Days of grace between the application and the first repayment. 14 for every product; empty means one instalment period after the payout |
| `loan_products.usual_months` | The number of months filled in on a new application; it can be changed there |

## 4. Key constraints

| Rule | Method |
|---|---|
| No cross-tenant links | Composite foreign keys that include `tenant_id` |
| Each journal line is a debit or a credit | `CHECK`: exactly one side is greater than zero |
| Journals balance | Trigger checks totals, overall and per branch, when status changes to `posted` |
| Posted records are immutable | `BEFORE UPDATE` and `BEFORE DELETE` triggers; a transaction may only move to `reversed`, once its counter-entry is posted. Journals never change; their reversal is found through `reversal_of_id` |
| Reversals mirror the original | Trigger compares amount, account and branch |
| Maker is not the checker | Trigger, with the tenant's limited self-approval exception (Q9) |
| Tills close only when explained | Trigger requires an authorised exception equal to the difference |
| One reversal per transaction | Unique key on the reversal's original reference |
| No duplicate provider payment | `UNIQUE (integration_id, provider_reference)` |
| No duplicate request | `UNIQUE (tenant_id, action, idempotency_key)` |
| One open session per till | Unique key on a value that is empty when the session is closed |
| No double accrual | Unique key on account and accrual date |

A database administrator can still remove triggers. In production, the application's database user must not have that privilege, and backups must be kept separately.

## 5. Baseline data

Phase 2 will seed only permissions, role templates, the provider list, inactive plans and default settings. It will contain no tenant, customer, password or API key. The first Super Admin will be created by a one-time command-line setup step.

The starter chart of accounts is an editable template, copied when a tenant is created. An accountant should review it.

## 6. Phase 2 validation

The script will be imported into a clean database, then tested to confirm that:

1. every table, foreign key and trigger is created, and the import finishes without errors;
2. a cross-tenant link is rejected;
3. an unbalanced journal cannot be posted;
4. a posted journal cannot be changed or deleted;
5. duplicate idempotency keys and provider references are rejected.

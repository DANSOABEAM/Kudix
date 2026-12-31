# Treasury and cash management: final report

Date: 2026-12-30. Schema version 1.6.0. This answers section 8 of `KUDIX_Treasury_Claude_Agent_Prompt.pdf`.

> Changed later on 2026-12-30, on the owner's order: there is no Treasury section any more. Its page is now a simple **Vault** page under **Accounts** (`tenant/vault.php`). The steps ask, approve, send and receive, the counts, the cash differences and the reports are unchanged. Cashiers are called officers. This report describes the state before that.

Treasury is live on the practice copy, `http://localhost/kudix`, under **Cash**, **Treasury**. The General Manager and the accountant see it. A cashier uses **My till**.

## 1. What was there before

| Subject | State before | Where |
|---|---|---|
| Customer deposits, withdrawals and loan payouts through the cashier's open till, in one step with the accounting entry and receipt | Worked | `tenant/till.php`, `tenant/counter.php`, `tenant/take_deposit.php`, block `POSTING` |
| Tills for each cashier, sessions, closing by note and coin | Worked | tables `tellers`, `teller_sessions`, `cash_accounts` |
| Accounting entries that must balance and cannot be changed | Worked | tables `journal_entries`, `journal_lines` |
| Bank accounts, imported bank statements, comparison with the books | Worked, but full account numbers were shown | `tenant/bank_accounts.php`, `tenant/bank_reconcile.php` |
| Bank to vault and back | **Unsafe.** Booked at the moment of approval, on one general bank account, with no slip number, date or picture | `tenant/cash.php` |
| Vault to till, till to vault, till to till | **Unsafe.** No approval | `tenant/cash.php`, `tenant/till.php` |
| To another branch | **Incomplete.** Approved and received, but sending was not recorded | `tenant/cash.php` |
| Vault to vault in one branch, reversal, purpose, proof | Missing | |
| Several approvals by amount | Table existed, nothing used it | table `approval_policies` |
| Officers, limit and status of a vault; counting a vault | Missing | |
| Shortages and overages | Booked and cleared by an entry, but nobody had to look into them | `tenant/cash_differences.php` |
| One Treasury page and most cash reports | Missing | |
| Shortages taken from salaries | Never existed, and still does not | |

## 2. Requirement by requirement

**Working** = was there and worked. **Completed** = was there but incomplete or unsafe, now corrected. **New** = built now. Nothing is blocked.

| Requirement | Status | Note |
|---|---|---|
| **A. Banks** | | |
| Several bank accounts, status, currency, ledger balance | Working | The balance is the ledger balance of that account |
| Bank account for one branch | New | Optional |
| Hidden account numbers | Completed | Only the last four digits, except where the General Manager changes the account |
| Cash drawn or paid in, with number, date, person and picture | Completed | |
| Not complete before it is confirmed | Completed | A second person compares the slip |
| Comparison with bank statements | Working | |
| **B. Vaults** | | |
| Several vaults for a branch | Working | |
| Officer, second officer, limit, status | New | Officers are named for information; see section 8 |
| History with source, destination, person and time | Completed | |
| Cash of one branch kept from another | Completed | Only by an approved transfer to another branch |
| **C. Tills** | | |
| Own till for each cashier, sessions, opening cash, count, expected and counted cash | Working | |
| No cash work without an open till, or above what it holds | Working | Cash set aside for an approved transfer is now left out too |
| Cash to and from a till, till to till | Completed | Now approved, sent and received |
| **D. Customer cash** | | |
| Deposit enters the till first, updates account, till and books together, with receipt | Working | Tested again |
| Withdrawal checks account, balance, limits, approval and till | Working | Tested again |
| Later from the till to a vault you choose | Completed | |
| Internal movements are not deposits or income | Working | |
| **E. Transfers** | | |
| Every direction, also between branches | Completed | |
| Source, destination, amount, currency, purpose, person, number, times, status, proof | Completed | |
| Approval by someone else, always | Completed | One exception, decided by you: section 6 |
| Limits and up to three approvals | New | **Settings**, **Rules**; none set yet |
| Waiting, approved, sent, completed, rejected, cancelled, reversed | New | |
| Sending and receiving recorded apart | New | |
| The same cash cannot be used twice | Completed | Set aside from approval; locked in the database |
| **F. Loan payout** | | |
| Only approved loans, from an open till with enough cash, once only, with receipt and entries | Working | Not rewritten; tested again. Pays no cash that is set aside |
| **G. Counting and differences** | | |
| Count a vault or till at any time, by note and coin | New | |
| Expected cash from posted entries only; difference = counted less expected | Completed | |
| Explanation, notes, proof, findings, proposal, decision, entry | New | |
| Never taken from a salary | Working | |
| Stop a till with a large open difference | New | Off until you enter an amount |
| **H. Overview, reports, history** | | |
| Treasury page: balances, waiting work, movements, differences | New | |
| Filters by date, branch, place, staff, type and status | New | |
| Reports | Completed | Eight new: branch cash, cash transfers, bank accounts, vaults, tills, loans paid out from tills, counts, shortages and overages |
| Audit history that nobody can change | Completed | The new steps are in it |
| Print and Excel | Completed | |
| **3. Accounting** | Completed | Section 5 |
| **4. Security** | Completed | Checked on the server for every action |
| **5. Screens** | New | Separate lists: Waiting for my approval, To send, To receive, Done |

## 3. Files

**New**

| File | What it does |
|---|---|
| `tenant/treasury.php` | Where the cash is, what waits for whom, all transfers, open differences |
| `tenant/cash_transfer.php` | Ask for a transfer, and every step of one transfer |
| `tenant/cash_count.php` | Count a vault or an open till |
| `tenant/cash_case.php` | Look into a cash difference and decide |
| `tools/blocks/TREASURY.php` | The rules that these pages share |
| `tests/treasury_test.php` | 210 checks |
| `documentation/TREASURY_REPORT.md` | This report |

**Changed pages in `tenant/`**

| File | Change |
|---|---|
| `cash.php` | Officers, limit and status of vaults; moving cash now goes to Treasury |
| `till.php` | Ask, send and receive cash; explain a difference |
| `approvals.php` | Shows and decides cash transfers, also with several approvals |
| `rules.php` | Approvals by amount, stop of a till, daily count of vaults |
| `settings.php` | Its count of self-approvals no longer looks at transfers, because nobody can approve their own any more |
| `day_close.php` | Names cash on the way and vaults not counted |
| `cash_differences.php` | Tied to the investigation |
| `cash_book.php` | Names settled differences |
| `bank_accounts.php` | Branch of an account; hidden numbers |
| `bank_statement.php`, `bank_reconcile.php`, `reconciliations.php`, `expense.php`, `other_income.php` | Hidden account numbers |
| `reports.php` | Eight new reports |
| `download.php` | Opens bank slips and evidence, only for those who may see them |
| `assistant.php` | Knows the new pages |
| `call_over.php` | No change of its own; its shared code opens an investigation for accepted missing cash |

**Changed elsewhere**

- `index.php`: number of reports on the front page.
- `database/database.sql`, `tools/upgrade_database.php`: schema 1.6.0. The upgrade check now also sees the protections when you give it the administrator account.
- `tools/blocks/`: `POSTING`, `APPROVALS`, `TILLS`, `CALLOVER`, `FORMS`, `LAYOUT`, `GUIDE`, `EXPENSES`, `ACCOUNTING`.
- `tests/`: `bank`, `agents_test`, `closing_test`, `counter_test`, `performance_test`, `reports_test`, `schema_test` follow the new steps and numbers.
- `documentation/`: `02_FINANCIAL_POLICIES`, `03_DATABASE_PLAN`, `DAILY_BANKING_GUIDE`, `INSTALL_DATABASE`, `PROGRESS`.

Every page in KUDIX carries its own copy of the shared code. So the other pages in `tenant/`, `super_admin/`, `jobs/` and `webhooks/` changed too, but only in those copies.

## 4. Database

| Change | Detail |
|---|---|
| `cash_transfers` | New kinds and states; bank account, purpose, carrier, sender, receiver, slip, reversal |
| `bank_accounts` | Branch |
| `cash_accounts` | Second officer |
| New tables | `cash_counts`, `cash_count_lines`, `cash_cases`, `cash_case_notes` |
| Protections | Eight new ones: counts and notes cannot be changed or deleted, and a finished transfer or decided case stays as it is |

No table was removed and no balance or accounting entry changed. Upgrade another installation in this order:

1. Back up the database and the files, and check the backup.
2. Stop Apache and the scheduled KUDIX jobs.
3. Look first; this changes nothing: `W:\xamp\php\php.exe tools\upgrade_database.php --check --admin-user=root`
4. Make the changes: `W:\xamp\php\php.exe tools\upgrade_database.php --admin-user=root`
5. Copy the new pages. They need the new columns, so never copy them first.
6. Start Apache and the jobs, sign in and open **Treasury**.

`tools/upgrade_database.php` and the shared code it needs come with the new files, so run it from the new folder. Running it twice does no harm.

The practice copy is already upgraded. Its backup from just before is in `W:\xamp\kudix_private\backups\kudix-before-treasury`. To go back, restore both the database and the files from it; entries made since then would be lost.

## 5. Accounting

Treasury has no books of its own. Each finished step makes one entry in the existing journal, on the accounts set under **Posting accounts**. The entry names the transfer, and the transfer links to the entry.

| Movement | Debit | Credit |
|---|---|---|
| Vault to till | Till (`cash.till`) | Vault (`cash.vault`) |
| Till to vault | Vault | Till |
| Bank to vault | Vault | Ledger account of that bank account |
| Vault to bank | Ledger account of that bank account | Vault |
| To another branch | Receiving vault | Sending vault; each branch balances through `branch.clearing` |
| Missing cash accepted when a cashier's cash is confirmed | `cash.shortage` | Till |
| The institution bears a shortage | `cash.shortage_expense` | `cash.shortage`, or the vault or till if it was not booked yet |
| Missing cash is brought back | Vault | `cash.shortage` |
| Nobody claims an overage | `cash.overage`, or the vault or till if it was not booked yet | `income.other` |

Asking, approving and sending make no entry. The entry comes when the cash is received. A reversal is a new entry linked to the first; the first one stays.

## 6. Who may do what

No new role or permission was added.

| | General Manager | Accountant | Cashier |
|---|---|---|---|
| Treasury page, counts, cash reports | Yes | Yes | No |
| Ask for cash from a bank account or vault | No | Yes | Only from the vault to their own till |
| Ask for cash out of a till | No | No | Own till |
| Approve | Yes | Only cash that leaves a till | No |
| Send | No | Bank and vault | Own till |
| Receive | Vault, bank slip | Vault, bank slip | Own till |
| Look into a difference, propose | Yes | Yes | Only explain their own |
| Ask to reverse a finished transfer; the General Manager approves | No | Yes | No |
| Decide a difference | Yes | No | No |
| Set rules, vault officers and limits | Yes | No | No |

- Nobody approves their own transfer, and nobody receives what they sent.
- Someone who works in one branch sees and moves only that branch's cash.
- **Exception, decided by you on 2026-12-28:** **Confirm cash** at the end of the day stays one step, because a second person counts and receives the cash.

## 7. Tests

All suites ran on a separate test database, not on your records, and passed. Treasury alone has 210 checks. They cover every test that section 7 of the document asks for, among them two approvals, two receipts and two loan payouts at the same moment.

The others are deposits, counter, loans, groups, closing, accounting, approvals, reports, separation of institutions, security, backup and speed.

- The first speed run missed its limit on one page: 1.52 seconds against 1.5. The computer was busy with other tests. Run alone, the same page took 1.02 seconds and everything passed.
- After the upgrade the practice copy has the same totals as before: debits and credits GHS 666,102.49 each, in 362 entries. A second upgrade check found nothing to change.
- The pages were opened on the practice copy as General Manager, accountant and cashier. No transfer was made there, so that your records stay as they were.

**Limits**

- KUDIX does not talk to a bank. A person compares the slip, and later the bank statement.
- KUDIX cannot tell whether a picture really shows the slip.
- Nothing was tried with real cash, real staff or on a public server.

## 8. For you to decide

1. **Amounts.** From which amount are two or three approvals needed? Until you enter it, one is enough.
2. **Large differences.** From which amount should a till stand still? Until you enter it, none does.
3. **Vault count.** Must every vault be counted before the day closes? Now it is not required.
4. **Vault officers.** They are named only for information. Should only they be able to send and receive for their vault?
5. **Auditor.** With your three roles, only the General Manager reads the audit log. Do you want a role that can look but change nothing?
6. **CT-000255.** GHS 2,000 from Head Office to Kumasi was approved on 26/12/2026 but had not arrived. If the cash went, the accountant records it as sent and the General Manager as received. If not, cancel it.
7. **Six old differences**, DC-000001 to DC-000006, are now open: five shortages, together GHS 4,950, and one overage of GHS 100. They were in the books already.

Assumptions: KUDIX does not let anyone draw more from a bank account than the books show, and a bank movement always needs a slip and a second person.

## 9. Try it yourself

A till opens on the current business date, also when that date is ahead of today. Use small amounts: these entries stay in the practice books.

**Administrator (General Manager)**

1. **Cash**, **Tills**: open **Change vault**, name an officer and enter a limit.
2. **Settings**, **Rules**, **Who approves cash transfers**: add a rule if you want more than one approval.

**Treasury officer (accountant)**

3. **Cash**, **Treasury**, **Move cash**: ask for cash from the bank account to the Head Office vault. Balances stay the same.
4. Try to approve it. KUDIX does not let you.
5. As General Manager, approve it. Balances still stay the same.
6. As accountant, send it with the number, date and picture of the slip.

**Vault officer (General Manager, because the accountant sent it)**

7. **Treasury**, **To receive**: enter a wrong amount first; it is refused. Enter the right amount. Now the vault and the bank account change.
8. **Count**: count the vault by note and coin. If it differs, KUDIX opens a difference.

**Cashier (after the General Manager or accountant opened the till)**

9. **My till**: ask the vault for cash. The General Manager approves, the accountant sends, you receive.
10. Take a deposit. The till and the customer's account both go up.
11. **My till**: return cash to the vault. The accountant approves, you send, and the General Manager or accountant receives.
12. Open the address `tenant/treasury.php`. It is refused.

**Auditor (General Manager, until there is such a role)**

13. **Treasury**: open a finished transfer. See each person and time, and open its accounting entry.
14. **Audit log**: search for its number.
15. **Reports**, group cash: open **Cash transfers** and save it as Excel.

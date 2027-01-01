# KUDIX: Financial Workflows and Policies

Status: **Q1-Q13 approved with their defaults on 2026-12-26**; Q14 was answered on 2026-12-26; Q15-Q17 are open. Section 6 (savings and cash) was approved with Phase 6 on 2026-12-26. Section 7 (susu) was approved with Phase 7 on 2026-12-26. Section 8 (loans) was approved with Phase 8 on 2026-12-26. Section 9 (agents and cash between branches) was approved with Phase 9 on 2026-12-26. Section 10 (accounting) was built in Phase 10 and awaits approval. Everything marked "default" is a starting value that each tenant can change. The institution's accountant should review this document.

## 1. Money and rounding

- Amounts are stored as `DECIMAL(19,4)`, interest rates as `DECIMAL(9,6)` and daily accruals as `DECIMAL(24,10)`.
- PHP uses `bcmath` on strings. Floating-point numbers are never used for money.
- Posted amounts are rounded half-up to the currency's decimal places (2 for GHS).
- Accruals keep full precision and are rounded only when posted.
- The final loan instalment absorbs rounding differences, so the schedule equals the loan exactly.

## 2. Posting rules

Every financial action runs inside one database transaction:

1. Check permission, CSRF token and idempotency key. A repeated key returns the original result.
2. Lock rows in this fixed order: business date, till or collector's cash, susu account, savings accounts by ascending ID, then loans by ascending ID.
3. Recheck status, balance, limits, approval and open financial period using the locked rows.
4. Write the operational transaction and update the balance.
5. Create the journal and its lines, then mark it posted. The database rejects it if unbalanced.
6. Write the audit event and queue notifications.
7. Commit. Any failure rolls back every step.

Transaction states:

```mermaid
stateDiagram-v2
  [*] --> initiated
  initiated --> pending_approval
  initiated --> processing
  pending_approval --> approved
  pending_approval --> cancelled
  approved --> processing
  processing --> posted
  processing --> failed
  posted --> reversed
```

`reversed` marks the original as having a linked, posted counter-entry. Its amount, date and lines never change.

## 3. Automatic journals

Accounts are chosen through each tenant's mappings, not fixed codes.

| Event | Debit | Credit |
|---|---|---|
| Cash deposit | Till cash | Customer savings (liability) |
| Cash withdrawal | Customer savings | Till cash |
| Transfer between customers | Sender's savings | Receiver's savings |
| Account fee | Customer savings | Fee income |
| Savings interest accrued | Interest expense | Interest payable |
| Savings interest paid to account | Interest payable | Customer savings |
| Susu collected in the field | Collector cash | Susu deposits (liability) |
| Collector remits to teller | Till cash | Collector cash |
| Susu commission | Susu deposits | Commission income |
| Loan disbursed to savings | Loan principal | Customer savings |
| Loan disbursed in cash | Loan principal | Till cash |
| Loan interest accrued | Interest receivable | Interest income |
| Loan repayment | Till cash or savings | Penalty, fee, interest receivable, principal |
| Loan provision | Impairment expense | Loan loss allowance |
| Loan write-off | Loan loss allowance | Loan principal and receivables |
| Recovery after write-off | Till cash | Recovery income |
| Fixed deposit opened | Customer savings or cash | Fixed deposits (liability) |
| Fixed deposit matured | Fixed deposits and interest payable | Customer savings or cash |
| Till shortage | Shortage suspense | Till cash |
| Till overage | Till cash | Overage suspense |
| Collector lost all cash | Shortage suspense | Collector cash |
| Savings interest corrected upwards | Interest expense | Interest payable |
| Year end | Income accounts and retained earnings | Expense accounts and retained earnings |
| Expense paid | Expense | Cash or bank |
| Mobile money deposit confirmed | Provider settlement account | Customer savings |

**Activity at another branch.** If a customer of Branch A deposits at Branch B, the journal adds inter-branch clearing lines so each branch balances separately.

**Subscription billing.** KUDIX's own fees are kept in separate platform tables and never appear in tenant ledgers.

## 4. Loan calculation methods

Example: GHS 1,200 at 3% per month for 6 months.

| Method | How interest is calculated | Regular instalment | Total interest |
|---|---|---|---|
| Flat | Original principal × rate × term | 236.00 | 216.00 |
| Reducing, equal instalments | Outstanding balance, level payment | 221.52 | 129.10 |
| Reducing, equal principal | Outstanding balance, principal of 200 each month | 236.00 falling to 206.00 | 126.00 |

Each product also sets day-count basis, repayment frequency, grace type and treatment of non-working days. An approved loan stores a copy of its rules, so later product changes do not affect it.

**Rate of the product or of the application.** A product either has a rate, which then counts for every application, or its rate is left empty. With an empty rate, the rate is entered on each application (0 to 100%, up to six decimals) and nothing is saved without it. The method and what the rate is counted on (a month, a year, a week, a day) always come from the product. In a group loan, one rate counts for all members. The person who decides sees the rate and the interest in cedis; to change it, the application is returned. When the rate of a product is emptied, applications already sent keep the old rate and drafts ask for one.

**Amount.** A loan product has no smallest or largest amount (the owner's wish, 2026-12-31). What still limits a loan: the guaranteed fund (the percentage of the product), one loan at a time, the limit of the branch and of an approval stage where they are set, and the approval itself. Nobody can approve more than was asked for.

**Grace period.** The first repayment falls 14 days after the date of application (the owner's rule, set for each product as a number of days, 1 to 92). When that day has passed, it is 14 days after today. The date can be changed on the application. When the number of days is empty, the first repayment falls one instalment period after the payout. A loan repaid once falls due after the days of grace plus its months. No interest is added for the days of grace. Loans from before this rule keep their dates.

**Months and instalments.** Instalments = months × instalments in a year ÷ 12, rounded: 1, 2, 3 and 6 months are 4, 9, 13 and 26 weekly instalments. With **flat** interest and a rate for a month or a year, the interest is **amount × rate × number of months**, with the months as the application shows them: 4 weekly instalments are one month. A number that is not whole is rounded to one decimal: 20 weeks are 4.6 months. A loan repaid once has one instalment.

The practice institution uses flat interest for every loan product (the owner's wish, 2026-12-31). Loans paid out before keep their own method. When a flat loan is paid off early, half of the interest not earned yet is given up; that share is a starting value, and the owner has to confirm it. **Daily repayments** fall on Monday to Friday only (the owner's wish, 2026-12-31): a year has 260 of them, so 1, 2, 3 and 6 months are 22, 43, 65 and 130 instalments. A start date on a Saturday or Sunday becomes the Monday after it. Interest still runs for the whole time, weekends included: it is spread over the days that are paid. Daily loans from before this rule keep their schedule. Reducing-balance interest is still worked out for each instalment period.

## 5. Other lifecycle rules

- **Arrears:** days overdue are counted from the oldest unpaid instalment. The whole outstanding principal of that loan counts towards PAR.
- **Restructuring:** creates a new schedule version; the previous version is kept.
- **Closed periods:** nothing can be posted into them. Corrections go into the open period with a reference to the original.
- **Reversals:** blocked when later activity depends on the original, until that activity is reversed or an authorised adjustment is made.
- **End of day:** can be safely rerun, because each accrual is unique for one account and date.

## 6. Savings and cash rules (Phase 6)

**Receipts and journals**

- One receipt has one journal. A fee, or the two sides of a transfer, share the receipt number and are reversed together.
- Closing payouts and interest payments cannot be reversed. Corrections to interest follow in Phase 10.
- If no financial period exists for the month, one is created. Nothing can be posted into a closed period.

**Interest**

- Each calendar day's interest is the closing balance × yearly rate ÷ 365, or ÷ 360 if the product says so. It is kept to 10 decimal places.
- The ledger follows the rounded total of each branch every day.
- Interest is paid at the end of each month, quarter, half-year or year, as the product sets. Fractions of a pesewa carry forward.
- Dormant accounts are paid. Frozen accounts keep earning and are paid after they are unfrozen.
- A product can instead pay on the **lowest closing balance** of the month: that balance x rate / 100 / days in the year x days the account was open in the month, worked out once on the last day of the month. A product cannot change to or from this way once it has accounts. Interest on average balances is not supported.

**Who must approve**

| Action | Rule |
|---|---|
| New account, closing, charge, reversal | Always a second person |
| KYC review | Anyone with the right to it, also the person who added the documents (owner, 2026-12-28) |
| Deposit, withdrawal or transfer above the limit | Second person; the teller then completes a deposit or withdrawal at the counter |
| Any cash transfer between a bank account, a vault and a till, its reversal, and opening cash | Someone other than the person who asked. More approvals only when the institution sets them under **Rules** |
| What becomes of a cash difference | A manager who neither proposed it nor holds the till |
| Till difference | A supervisor other than the teller, with an explanation |
| Freeze, hold, signatories, target | One person, with a reason; the audit log records it. No standard role has these permissions |

With limited self-approval switched on, a person may approve their own request up to the set amount. Account openings are excluded, and each use is counted in Settings.

**Tills**

- A till cannot open without deposit and withdrawal limits above zero, or if the count differs from its records.
- A till opens on the current business date, also when that date is ahead of the calendar (2026-12-30). The page then says so, and Day close warns before a day is closed that has not come yet.
- Cash between a bank account, a vault and a till counts as moved only when someone else has counted it. See **Cash between bank, vault and till**, below.
- The day cannot close while a till holds cash or cash is on the way. With the three roles, empty tills close together with the day (since 2026-12-31).

**Cash between bank, vault and till** (ordered by the owner on 2026-12-30; the page for it is **Vault**)

- Every transfer of cash is asked for, approved by someone else, sent, and received by someone other than its sender. Each step keeps the person and the time. Approval alone moves nothing.
- The books change once, when the cash was received. From the approval until then the amount is set aside, so that nothing else can use it. A transfer that is rejected or cancelled never touches the books and is kept.
- Cash drawn or paid in at a bank is complete only with the number, the date and a picture of the bank slip, compared by someone other than the person who went to the bank. One slip serves one movement.
- KUDIX refuses to draw more than the books show at that bank account, to send more than a vault or till can give, to fill a vault or till above its limit, to use a till that is closed or suspended, and to move cash to another branch when the settings do not allow it.
- No internal movement is a customer deposit or income.
- A finished transfer is never changed. It is reversed by a linked entry that needs approval too, while the cash is still where it went.
- KUDIX sets no amounts by itself. Until the institution enters its own under **Rules**, one approval is enough for every amount, no till is stopped by a difference, and vaults need no daily count.
- Confirming the cash of an officer at the end of the day stays one step (owner, 2026-12-28), because a second person counts and receives it.
- A vault or a till can be counted at any time. What should be there is the opening cash, plus what was received, less what was paid out, all from posted entries. A count never changes the books.
- Every shortage and overage is looked into: the officer explains, others note what they find, one person proposes and a manager decides. The decision makes the entry: the institution bears it, the cash was brought back, a wrong entry explains it, nobody claims it, or it goes back to its owner. **KUDIX never takes a difference from anybody's salary.**

| Movement | Debit | Credit |
|---|---|---|
| Vault to till | The till (mapping `cash.till`) | The vault (mapping `cash.vault`) |
| Till to vault | The vault | The till |
| Bank to vault | The vault | The ledger account of that bank account |
| Vault to bank | The ledger account of that bank account | The vault |
| To another branch | The receiving vault | The sending vault, each branch balanced through `branch.clearing` |
| Shortage found when the cash of an officer is confirmed | `cash.shortage` | The till |
| The institution bears a shortage | `cash.shortage_expense` | `cash.shortage`, or the vault or till when it was not in the books yet |
| Nobody claims an overage | `cash.overage`, or the vault or till when it was not in the books yet | `income.other` |
| Missing cash is brought back | The vault | `cash.shortage` |

**Closing the day**

- It covers the whole institution, and either finishes completely or changes nothing.
- The next date can be at most 7 days after today's real date.
- A monthly fee is skipped, and listed, when the account cannot cover it.
- A difference between records and ledger is shown and recorded. It does not stop the closing.

## 7. Susu rules (Phase 7)

**Cycles and contributions**

- A cycle is a set number of contributions, 1 to 366, paid daily, weekly or monthly. The amount stays the same for the whole cycle.
- Daily contributions fall only on the route's collection days. A month that is too short uses its last day.
- Collectors record whole contributions, not part of one. Each payment fills the oldest unpaid date first.
- An unpaid date counts as missed from the next business day. There is no penalty.
- Opening an account needs approved KYC (if the institution requires it) but no second person, because no money moves. Joint and group customers cannot hold a susu account; their members can.

**Commission**

- Taken once in each cycle, at the payout or from the first contribution, as the product sets. A percentage can be taken only at the payout.
- It never exceeds what the customer has paid in.
- An early payout carries the full commission.
- The cycle and commission of a product cannot change while customers are in a cycle with it.

**Collectors' cash**

- Each collector has a cash account and a limit that a manager must set. Collecting stops at the limit.
- A collector hands over everything at once. They declare the amount, and the teller counts independently. Both figures must match.
- If the amount differs from the records, a supervisor must accept it first. The difference goes to the shortage or overage account.
- Collecting stops while a handover is waiting. A supervisor can hand over for an absent collector.
- The day cannot close while a handover is waiting. **It can close while a collector still holds cash**; the page lists who and how much.

**Payouts**

- Possible when every contribution is paid or the last date has come. Earlier only if the product allows it, and always with approval.
- The whole balance is paid, in cash or into the customer's own savings account.
- Within the teller's withdrawal limit, the teller pays alone. Above it, a second person approves.
- No contribution is taken while a payout request is waiting. Unused requests expire at day close.

**Reversals**

- Contributions, payouts and handovers can be reversed, always with a second person.
- Cash returns through the same till or collector, which must hold enough.
- A payout can be reversed until the next cycle has received money.

## 8. Loan rules (Phase 8)

**Terms**

- An approved loan keeps its own copy of the product's rules. Later product changes affect new approvals only.
- A rate for another period is converted through a year of 12 months, 52 weeks or the product's 365 or 360 days.
- A loan repaid once at the end counts its term in months.
- Grace periods count as part of the term. When nothing is paid at first, that interest is due with the first instalment; it does not earn interest itself.
- Weekend due dates can stay, move to Monday or move to Friday. Public holidays entered under **Rules** are avoided the same way. They affect new schedules only, not those already made.
- Staff may move the first due date by up to 15 days. The interest does not change.

**Interest**

- Interest comes from the schedule. Each instalment's interest is earned evenly over its days and equals the schedule on the due date.
- Paying late brings a penalty, not extra interest. Paying an instalment early does not reduce its interest; settling the whole loan early does.
- The product chooses whether interest is income daily or only when paid.
- After the product's number of overdue days, unpaid interest stops counting as income. What was already counted stays as a receivable. When the arrears are cleared, or the loan is rescheduled, the missing interest is counted at once.

**Fees and penalties**

- Fees are taken from the loan, paid upfront or added to the instalments. All are income when charged, on every product.
- Insurance must have its own ledger account, chosen in the product.
- **Percentage penalty:** charged on the overdue principal and interest of each late instalment, once after the grace days and again every 30 days while it stays unpaid, up to a cap that must be set. Making the cap equal to the penalty charges it only once.
- **Fixed penalty:** once for each late instalment.
- No penalty on fees or penalties, and none while interest is suspended.

**Approval and payout**

- Each product has its own approval stages. A stage can be tied to a role. An optional stage is skipped when an earlier stage may approve the amount alone.
- The person who applied cannot approve, and nobody decides two stages of one application. Set by the owner on 2026-12-31: whoever submitted or assessed an application that somebody else made may approve it. The limited self-approval setting can relax only the first of these.
- Approving with an unmet check needs a written explanation.
- Payout needs approved KYC, the guarantors and collateral the product asks for, and paid upfront fees. Set by the owner on 2026-12-31: only the accountant or the General Manager pays out, never an officer. It is not the last approver. Who entered the application may pay it out, because otherwise a loan entered by one of the two and approved by the other could not be paid; the rule **Loan payout** switches that off.

**Repayment**

- What is due comes first, in the product's order; anything more pays later instalments, earliest first. Nobody can pay more than is owed.
- Cash above the teller's limit, and every bank payment, needs a second person.
- **Early payoff:** principal, fees, penalties, and interest as the product says: up to that day, all of it, or all of it less a share of the unearned part. Flat loans cannot use "up to that day".

**Changes, losses and reversals** always need a second person.

- Rescheduling spreads the principal over new instalments. Unpaid interest earned so far, fees and penalties are due with the first one, without interest on them. Old schedules are kept.
- A write-off is charged to the loan loss allowance. Until provisions are posted (Phase 10), that account can show a debit balance. Later payments are recovery income. A write-off cannot be reversed.
- Only the latest repayment can be reversed. A payout can be reversed until something has been repaid.

**Portfolio at risk** is the whole principal of loans with an instalment late by at least the chosen days, divided by all principal owed.

## 9. Cash between tills and branches (Phase 9)

Agents, with their wallets and commission, were part of this section until version 1.7.8. They were removed on 2027-01-01 at the owner's wish; officers do this work. No agent had ever been recorded.

**Cash between tills and branches**

- A teller can give cash to another open till of the branch. It moves when the other teller confirms.
- Cash for another branch needs approval. It stays in the sending vault's records, set aside, until the receiving branch counts the same amount. It does not stop the day from closing; day close reports it.

## 10. Accounting rules (Phase 10)

**Entries by hand**

- Three kinds: ordinary entry, period-end adjustment and opening balance. An entry is outside the books until a second person approves it. The allowance in Settings for approving one's own work can apply, by amount.
- The date cannot be after the business date, and the month must be open. Only a period-end adjustment can go into a month that is being closed.
- Customer, loan and cash accounts cannot be used by hand, because they follow their own records. Correct those through the transaction itself.
- An entry across branches gets inter-branch lines, so that every branch balances alone.
- An entry made by hand is corrected by a reversal, which needs approval and carries the current business date. Nothing in the books is changed or deleted.

**Accounts behind automatic postings**

- One account for each kind of posting. A product or a branch can have its own; a product's account comes before a branch's.
- A change starts on the business date or later. Earlier entries stay where they are.
- The account behind customer balances can change only while no balance exists there, so the records and the ledger always agree.

**Bank reconciliation**

- Each bank account has its own ledger account. Statements come in as Excel or CSV files; a line already imported is left out.
- KUDIX matches only what is certain: the same reference, or an amount that occurs once within 7 days. Staff match the rest.
- It can be sent for approval only when nothing is unexplained. Statement lines that are not in the ledger need a note.
- Someone other than the preparer approves it, always. Approved matches cannot change.

**Shortages, overages and lost cash**

- They wait in their own account until an approved entry moves them to an expense, to income or to what the person owes. KUDIX does not decide who pays.
- When a collector has lost all their cash, a person who may approve cash moves the amount to shortages. The customers' contributions stay valid.

**Loan provisions**

- The amount is the principal still owed times the percentage of the loan's class. The class depends on the days late.
- **KUDIX supplies no days and no percentages. Nothing is posted until the institution enters its own.** The class names shown are only examples.
- Each run posts only the change since the last one: impairment expense against the loan loss allowance. A second person always approves it, on the same day.
- A write-off uses the allowance. If the allowance was too small, the next run charges the rest.
- Prepare provisions on the last business day of the month, before closing that day.

**Savings interest corrections**

- Only interest that has been worked out but not yet paid can be corrected. A second person always approves it.

**Closing a month and a year**

- Each period is a calendar month. It goes from open to closing to closed, in order. **A closed month is never opened again**; later corrections go into the current month.
- A month cannot close while entries wait for approval, its last business day is open, or records and ledger differ. KUDIX also points out banks that are not reconciled, differences that are not cleared and provisions that were not run, but does not stop you.
- The year is closed together with its last month, which the accountant chooses. Income and expenses move to retained earnings, for each branch. A second person always approves it.

**Statements**

- Trial balance, income statement, balance sheet and cash flow statement (indirect method), for the institution or one branch. They come only from entries in the books.
- They follow the institution's own chart of accounts. They are not a regulatory return, and an accountant must confirm that the layout meets the reporting standard the institution uses.

## 11. Fixed deposits (Phase 11)

- A deposit keeps its own copy of the product's rate, method, days in a year and early withdrawal rule. Changing the product affects new deposits only.
- Interest runs for whole days from the start date to the maturity date, and stops there. **Simple** interest is on the amount deposited; **compound** interest is added at each month anniversary the product sets.
- Each day close books the day's interest: debit interest expense, credit interest payable, rounded deposit by deposit.
- A second person approves every opening, payout, renewal, early withdrawal and reversal. Nobody handles their own deposit.
- **Taking the money out early (Q15, default used):** the product's lower rate is paid for the days the money stayed. The interest already booked above that goes to penalty income. The principal is always paid in full. A product can also refuse early withdrawal.
- **Renewal** uses the product's present rate. When it was the customer's instruction, the new deposit starts on the maturity date, without a gap. When the customer changes their mind after maturity, it starts today. A matured deposit that nobody renews earns nothing more.
- An opening can be reversed only before the first interest is booked. A renewal can be reversed only before the new deposit earns.
- Requests to open wait until they are decided. Requests to pay out, break or renew expire at the day close, because the amount changes.

| Event | Debit | Credit |
|---|---|---|
| Opened | Savings or cash | Fixed deposits |
| Day's interest | Fixed deposit interest expense | Interest payable |
| Paid at maturity | Fixed deposits, interest payable | Savings or cash |
| Taken out early | Fixed deposits, interest payable | Savings or cash, penalty income |
| Renewed | Fixed deposits, interest payable | Fixed deposits (new), savings for interest paid out |

## 12. Expenses, other income and budgets (Phase 11)

- An expense goes through request, approval and posting. Approval books nothing. It enters the ledger when someone who may post pays it, or records it as a bill to pay later.
- The person who asks never approves. The original approval also covers paying the bill.
- **Tax withheld** is an amount typed by staff. KUDIX holds no tax rates (Q16).
- **Salaries** (asked for by the owner on 2026-12-31) are paid as an expense of the branch: one person sends the month, another approves, and then it is paid from the bank or a vault. Debit staff costs with basic pay, allowances and the SSNIT of the institution; credit the bank or vault with the take-home pay; credit the account for tax withheld with income tax and both parts of SSNIT, until they are paid over by an accounting entry. All amounts are typed for each person; KUDIX knows no SSNIT or PAYE rates. Nobody enters their own salary, and nobody is paid twice for one month.
- Repeating expenses become drafts at the day close. Staff check the amount and send each one for approval.
- Other income enters the books when a second person approves it.
- A paid bill is reversed in two steps: first the payment, then the bill. Cash goes back to where it came from.
- A budget is written by account, branch and month. Someone other than its author approves it, and it is then fixed until reopened. Actual figures always come from the ledger, without the year-end closing entry.

## 13. Messages to customers

- Set by the owner on 2026-12-29: a customer gets an SMS **on their birthday and at no other time**. Transactions, loans, reminders and changed details send nothing.
- The wish goes out only when the institution left it on, an SMS provider works, and the customer's latest recorded answer allows SMS. It goes out once a year.
- Password messages go to staff only, because the person asks for them.

## 14. Payments through providers (Phase 12)

- A payment is saved with its own reference before the provider is asked, so it cannot be lost or sent twice.
- **"Accepted" is never "paid".** Money enters the books only after KUDIX has asked the provider itself, and the reference, amount and currency all match. A notice from a provider only makes KUDIX ask at once. A bank transfer is posted after a second person has seen it in the bank.
- If the reference, amount or currency differ, the payment becomes **Needs checking**, and nothing is posted.
- No answer means "unknown". KUDIX asks again and never sends the same payment a second time.
- A request that the customer does not approve expires after two days. If the money still arrives later, the next check posts it.
- A payment that the provider does not know after three checks counts as failed: after 15 minutes for money in, after 60 minutes for money out.
- **Money out** (savings withdrawals and loan payouts) always needs a second person before it is sent. The amount is held on the savings account until the result is known.
- Provider fees are not guessed. A fee is booked only when the provider reports it, as a cost to the institution. Fees that are only on the provider's statement are entered when its money is moved to the bank.
- The provider's file is compared with KUDIX line by line. A second person approves the result.
- Provider keys are encrypted and never shown again. Changing a connection's settings switches it off until it has been tested.

| Event | Debit | Credit |
|---|---|---|
| Customer pays into savings, or repays a loan | Provider or bank account | Savings, or loan accounts as in section 8 |
| Savings withdrawal or loan payout sent | Savings or loan accounts | Provider or bank account |
| Provider fee | Provider charges | Provider or bank account |

## 15. No online access for customers

Set by the owner on 2026-12-29: customers cannot sign in, and there is no phone banking. Only staff see records. Earlier sign-ins are closed; their history is kept.

## 16. Guaranteed fund, areas and three roles (2026-12-28)

- Every customer has a loan repayment account and a guaranteed fund account. Numbers rise by one for each customer, from 100000001000 and 200000001000. The last four digits stay different for the first 9,000 customers of an institution; the whole number is always different.
- The loan repayment account is the customer's number for paying the loan. The amount owed is the loan itself in the ledger, so nothing is counted twice.
- The guaranteed fund account is the customer's money: a liability of the institution, without interest. Deposits debit cash and credit customer deposits.
- Each loan product has a guaranteed fund percentage, set by the General Manager. There is no built-in value; without it no application can be sent. The amount needed is rounded up to the pesewa. The owner set the rule at 10% on 2026-12-28.
- An application is refused when it is saved, and again when it is sent, if the free guaranteed fund is below that percentage of the amount. Exactly the percentage is enough. Money held for one loan does not count for another.
- Set by the owner on 2026-12-29: **one loan at a time**, for a customer and for a group. No application is saved, sent, approved or paid out while an earlier loan is still owed (also when written off), waits for payout, or an earlier application waits for a decision. There is no refinancing. The guaranteed fund may finish the running loan (set by the owner on 2026-12-30), and then a new application can be made at once.
- When an application is sent, that amount is held in the guaranteed fund. It is let go when the application is refused or withdrawn, or when the loan is repaid. Held guaranteed fund cannot be withdrawn.
- Set by the owner on 2026-12-29: **loan repayments and guaranteed fund deposits need no approval.** With the three roles they are posted as soon as they are saved, whatever the amount; the limit of a till counts only for loans paid out in cash. Paying a loan from the customer's guaranteed fund was posted at once as well until 2026-12-31 (see below). A reason is required, and the guaranteed fund never pays more than it can. Since 2026-12-30 the accountant and the General Manager can enter such a payment as well; cash is still received by officers only. What the fund paid is gone from it, so the customer must fill it up again before the next loan reaches its percentage.
- Paying guaranteed fund back to a customer is money that leaves the institution. It still needs the approval of the General Manager.
- Set by the owner on 2026-12-31: **guaranteed fund is paid back only to a customer without a loan to pay.** A loan that waits to be paid out, runs, is late or was written off and is still owed stops it. KUDIX checks this when the money is paid. Since the owner's order of 2026-12-31 (schema 1.7.2) **only the General Manager pays guaranteed fund back**, from a vault of the branch or their own till. What they enter counts at once, without a second person; the accountant gets a notice and the audit log names who did it. They may take back such a payment on the same business day. Institutions with wider roles keep the request, the approval and the payment by another person.
- Set by the owner on 2026-12-31, in place of the rule of 2026-12-29: **paying a loan from the customer's guaranteed fund always needs the General Manager.** The accountant and the officers ask; nothing moves before the answer, and an unanswered question ends with the business day. What the General Manager enters is posted at once with the General Manager as approver.
- Set by the owner on 2026-12-31: **the General Manager and the accountant take deposits too.** Each gets a till with the first entry. It has a payout limit of 0. The cash is confirmed by somebody else.
- Set by the owner on 2026-12-31: **officers do not close tills.** Empty tills close with the business day; a till with cash is counted by the General Manager or the accountant, never by its owner.
- Set by the owner on 2026-12-31: every officer sees PAR of all officers.
- A loan application needs a guarantor with a picture and an ID, when the product asks for guarantors.
- Set by the owner on 2026-12-28: the General Manager, the accountant and the officers all add and edit customers and make loan applications. The General Manager **or** the accountant approves a loan; one approval is enough. Nobody approves an application they made or assessed, and the approver never pays out the loan. Since 2026-12-30 the General Manager may pay out a loan that the accountant approved.
- Set by the owner on 2026-12-30: **every payout is kept in the disbursement record**: who applied, approved and paid, from which till, vault or bank account, the bank reference, who received the money, the ID that was shown, and the accounting entry. The record cannot be changed. A payout from a vault needs the right to move or approve cash. Payouts made before that day show "Not recorded" where nothing was asked.
- The accountant also decides requests about loans, such as the reversal of a payout, but never their own request. Requests about guaranteed fund stay with the General Manager.
- An area has one officer. Choosing the area of a customer chooses the officer; it can be changed by hand. Since 2026-12-30 any officer may be chosen for a customer or a loan, also from another area.
- A deposit check is a record on its own. It changes no posted entry and cannot be edited; a later check adds a new record.
- Set by the owner on 2026-12-28: an officer may reverse their own cash guaranteed fund deposits and loan repayments **without approval**, on the business day they were entered. Since 2026-12-31 this holds **until the day is closed, whatever the state of the till**: if the cash is still in the till it leaves the till; if it was confirmed already it leaves the vault, and a record with the minus sign lowers the confirmed cash. A reason is required. The reversal is an opposite entry; nothing is deleted. It is written to the audit log, and the General Manager and the accountant get a notice.
- Set by the owner on 2026-12-28: the General Manager and the accountant may reverse the guaranteed fund deposits and loan repayments of any officer, on the business day they were entered, without a second approval. A cash entry goes back through the officer's own till, or out of the vault if the cash was confirmed already. The officer and the other approvers get a notice, and the audit log names who did it.
- Every other reversal needs approval as before: an earlier day, an officer reversing another officer's entry, or guaranteed fund paid back to a customer on an earlier day. A loan paid from the guaranteed fund is reversed from its receipt on the same day, without a till, because no cash moved. A guaranteed fund deposit cannot be reversed while it is held as guarantee for a loan, and a later repayment of a loan is reversed before an earlier one.
- Set by the owner on 2026-12-28: with the three roles, **only the General Manager and the accountant open a till**. It opens with the balance that the ledger shows for it; the officer counts at closing. If that balance changed after the page was opened, the opening is refused and the new amount is shown. Institutions that build wider roles keep officers who open their own till with a count.
- Set by the owner on 2026-12-28: the call over shows the **current business day only** and starts empty after every day close. Nothing is deleted; earlier entries stay in the ledger, on receipts, under Reconcile and in the reports.
- Set by the owner on 2026-12-31: **a reversed entry is shown nowhere.** The entry and its correction are both left out of every list, statement, search, report, Excel file and receipt. Both stay in the database, unchanged, and every balance and total still counts them, so the books do not change. Only the audit log and the notice to the managers tell who reversed what, when and why. The ledger and the cash book show one line, **Corrections that belong to other days**, when only one of the two entries lies between the chosen dates, so that opening and closing balance agree.
- Cash given back today for an entry of an earlier day is taken off the officer's cash in the call over, without a line of its own.
- Set by the owner on 2026-12-31: **a loan paid from the guaranteed fund does not stand in the call over**, and not in its totals, because no cash moved. It stands under **Reconcile** of the customer. The statement of the loan, the statement of the fund and the reports keep it, because their balances need it.
- A customer is reconciled under **Reconcile** from the list of entries between two dates. The comparison with the customer's card was taken out by the owner on 2026-12-28; earlier comparisons stay in the database as records. A difference is corrected by entering the missing receipt or reversing the wrong entry. There is no entry that simply sets a balance; the owner would have to decide who may do that and which ledger account carries the difference.
- Set by the owner on 2026-12-28, in place of the bank slips of the same day: **loan repayments and guaranteed fund deposits are received in cash only**. The server refuses every other method. Paying a loan from the customer's own guaranteed fund stays, because no money is received.
- Set by the owner on 2026-12-28, in place of the rule of the same day that kept cash to one area: **any officer may receive cash from any customer**, whatever the area. The entry counts in the call over of the officer who took the money. The area still says which officer looks after a customer. Taking money for a customer of another branch follows the setting for transactions between branches.
- At the end of the day the officer hands the cash in. The accountant or the General Manager counts it and confirms it against the entries, guaranteed fund and loan repayments together. KUDIX then moves the cash from the till into the vault of the branch: one journal, nothing at a bank. If entries changed after the page was opened, the confirmation is refused and the new amount is shown.
- Cash that was already paid out of the till, for a loan or guaranteed fund given back, is stated and not asked for a second time.
- With the three roles, neither the till nor the day closes before the cash is confirmed. Missing cash is the one exception, below.
- Set by the owner on 2026-12-28: **the General Manager may accept that cash of an officer is short, with a written reason.** The accountant and the officers cannot. The General Manager enters what was counted; that goes into the vault. The missing part leaves the till into the ledger account for shortages (mapping `cash.shortage`), with the name, the reason and the time kept for good. The officer and the accountant are told. The customers' balances do not change, because they did pay. Who bears the shortage is decided afterwards under **Shortages and overages**, which needs a second approval. The same holds for a till that is counted short at closing.
- Nobody confirms their own cash, except within the institution's limit for approving own work. A confirmation cannot be edited or deleted.
- Moving money from the vault to a bank account is a transfer under **Vault** and is not part of a repayment.
- Set by the owner on 2026-12-28: **KYC may be approved by an officer, the accountant or the General Manager, also by the person who added the documents.** All required documents and facts must be there, and a risk rating must be chosen. Staff cannot approve their own customer record. The audit log names who approved.
- Set by the owner on 2026-12-29: **the processing and application fee is paid before a loan is applied for**, in cash, into the loan repayment account of the customer or the group. Nothing is taken from the loan any more; the customer receives the full amount. Without the fee the application is refused. The fee is set on each loan product; if none is set there, any fee that was paid is accepted.
- The fee is income when it is received (`loan.fee_income`). One fee is good for one application: it is used when the application is sent for approval. A returned or withdrawn application lets it go for the next one; a refused one keeps it. A paid fee is not given back as cash, except by reversing the entry on the same day.
- A loan that was approved before 2026-12-29 keeps the terms it was approved with.
- Set by the owner on 2026-12-29: **a group borrows through its members.** Each member who takes part has a loan with an own amount, an own guaranteed fund share and own repayments. The group pays one fee, worked out on the total. The guaranteed fund of every member who borrows must be enough for the amount of that member. Income is not asked for a group loan, so the limit on repayments as a share of income is not checked there.
- **A group gets no new loan while any member still owes**, on the loan of the group or on any other loan. The same holds while an earlier application waits or is not paid out to everyone. A member who still owes on the loan of the group cannot be removed from it.
- Set by the owner on 2026-12-29: **the General Manager alone may move the money of a wrong entry to the right account after the day is closed.** It covers guaranteed fund deposits, loan repayments and fees that an officer received in cash. A reason is required. The old loan repayment or fee stays in the database but is not shown any more; a guaranteed fund deposit stays visible, because the money leaves the account by a transfer. The correction is posted on the current business date through a clearing account, so no cash moves and no closed day changes. Since 2026-12-31, at the owner's request, the transfer page and **Reconcile** show the closed business day of the wrong entry as the date of the transfer; the accounting keeps the current business date. An entry of today is reversed under Call over. Guaranteed fund that is held for a loan, and a fee that an application has used, cannot be moved.
- An institution can still switch on or build other roles; then the wider menus for savings, susu and fixed deposits return.

## 17. Decisions needed from the owner

"Before" shows the latest phase by which the answer is needed.

| # | Question | Proposed default | Before |
|---|---|---|---|
| Q1 | Which loan interest methods should be supported at launch? | All three in section 4; each product chooses one | Phase 2 |
| Q2 | In what order does a repayment clear what is owed? | Oldest instalment first: penalty, fees, interest, principal | Phase 2 |
| Q3 | When is loan interest recognised as income? | Accrued daily, suspended after a configurable number of overdue days | Phase 2 |
| Q4 | Can customers transact at any branch? | Yes, with inter-branch entries; a tenant can turn it off | Phase 2 |
| Q5 | What happens when a tenant's subscription expires? | Grace period, then read-only with exports. No data is deleted | Phase 2 |
| Q6 | How do users identify their institution at login? | Institution code field; subdomains can be added later | Phase 2 |
| Q7 | How is Susu commission charged? | Configurable: one contribution per cycle, a percentage or a fixed amount. Default is one contribution per cycle | Phase 2 |
| Q8 | How is savings interest calculated? | Daily closing balance, 365-day year, paid monthly | Phase 6 |
| Q9 | Can a small institution let one person make and approve? | No by default. A tenant may allow it below a set amount, with every use reported. | Phase 5 |
| Q10 | What are the till and withdrawal approval limits? | No built-in amount. The tenant must set limits before a till can open | Phase 6 |
| Q11 | How are loan penalties charged? | Percentage of overdue principal and interest, after grace days, with a cap; no penalty on penalties | Phase 8 |
| Q12 | When are loan fees charged? | Each fee is either deducted at disbursement, paid upfront or added to instalments | Phase 8 |
| Q13 | What interest is due on early settlement? | Interest to the settlement date only, for reducing loans; rebate policy set per product for flat loans | Phase 8 |
| Q14 | What are the loan classification and provisioning percentages? | **Answered 2026-12-26: left blank.** Each institution enters its own; nothing is posted before that | Phase 10 |
| Q15 | What is the penalty for breaking a fixed deposit early? | **Default used:** reduced interest rate set per product; principal is never reduced | Phase 11 |
| Q16 | Which regulatory reports and tax rules apply? | To be supplied for the licence category; tax rates are configurable with effective dates | Phase 13 |
| Q18 | What percentage of a loan must the guaranteed fund be? | Answered 2026-12-28: 10%. Each institution still enters it on its loan products | Done |
| Q17 | What are the plan prices and limits? | Plans are seeded inactive, without prices | Phase 4 |

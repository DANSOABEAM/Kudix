# Daily Banking Guide

For staff of an institution that uses KUDIX. Since version 1.3.0 a new institution starts with three roles: General Manager, Accountant and Officer. **Section 0 is their whole working day.** The later sections explain each subject further, and also cover institutions that build more roles for themselves: tellers, officers, customer service, collectors, loan officers, managers and accountants. It covers customers, savings, tills, closing the day, susu, loans, agents and accounting. Administrators should read `INSTITUTION_GUIDE.md` first.

## 0. The three roles: customers, guaranteed fund and loans

**All three** take guaranteed fund deposits, loan repayments and fees in cash, see PAR of every officer, add and edit customers (their guaranteed fund and loan repayment accounts open by themselves), make loan applications, see the call over report of every officer, reverse wrong entries, approve KYC and reconcile customer accounts. Besides that:

| Role | Does |
|---|---|
| **General Manager** | Opens the tills; approves loans, every use of the guaranteed fund and accounting requests; pays out loans that somebody else approved; creates officer accounts, adds areas, sets the loan products |
| **Accountant** | Opens the tills; approves loans; counts and confirms the cash of every officer, counts tills and closes the day; pays guaranteed fund back from the vault; accounting, expenses, the vault, loan payouts from the vault or the bank |
| **Officer** | Takes guaranteed fund deposits and loan repayments in cash, hands the cash in, pays out loans and guaranteed fund in cash |

### Two accounts for every customer

KUDIX opens both when a customer is registered. The last digits are the same.

| Account | Starts at | Used for |
|---|---|---|
| Loan repayment account | 100000001000 | Paying the loan. Every payment lowers the loan repayment that is still to be paid |
| Guaranteed fund | 200000001000 | The customer's security for the loan |

### Set up once (General Manager)

1. **New**, then **Staff member**: choose the role **Officer**. Enter the till limits and tick the areas. Give the person the link; they choose their own password.
2. **Settings**, then **Areas**: add each area, with its branch, its officer and, if you have one, its agent. The agent is a second person with an officer account. They look after the customers of the area; any officer can receive their money. For somebody new, choose **New officer: make the account next** as the officer; KUDIX opens the page for the account with the area already ticked. Everything of the area then goes under that officer's name.
3. **Loans**, then **Loan products**: set **Guaranteed fund needed, percent of the loan**. No loan can be sent for approval before this is set. Your rule is 10%.

### From customer to loan

The steps marked **Anyone** can be done by an officer, the accountant or the General Manager.

1. **Anyone: New, then Customer.** Choose the area; its officer is chosen for you. Enter the guarantor with picture, ID, phone, work and address.
2. **Anyone:** press **Finish KYC** on the customer. Add the ID document, choose the risk rating and press **Approve KYC**, all on the same page. The page lists what is still missing.
3. **Officer: Deposit.** Type the guaranteed fund account number and take the customer's guaranteed fund. In the box **Processing and application fee** take the fee. Both are needed before a loan can be applied for. The fee is no longer taken from the loan: the customer receives the full amount.
4. **Anyone: New, then Loan application.** Find the customer by name, phone number or account number. Enter the date, amount, how often it is repaid (daily, weekly, every two weeks, monthly), the start date and the end date. Save it, then send it for approval. If the free guaranteed fund is below 10% of the amount, KUDIX shows it in red, says how much is missing and refuses the application. At exactly 10% or more it can go on. **A customer or group has one loan at a time**, whatever is in the guaranteed fund. No new loan is processed while anything is still owed, while a loan waits for payout, or while an application waits for a decision. KUDIX names that loan and refuses the new one. For a group, a loan of any member counts too.
5. **General Manager or accountant: More, then Approvals.** Waiting loans are at the top. Approve, return or refuse. One approval is enough; nobody approves their own application.
6. **Payout:** **Loans**, then **Disbursement**, lists every approved loan. Another officer pays from their till; the accountant or the General Manager pays from the vault or a bank account. They get a notice when the loan is approved. They press **Pay out**, there or on the customer's page, choose where the money comes from, write who receives it and the ID that was shown, tick that they checked the customer's identity, and confirm. Everyone else reads there who can do it. The person who approved cannot pay out. The officer who applied cannot either, unless the General Manager allows it under **Rules**, **Loan payout**.
7. **Any officer: Deposit.** Type the loan repayment account number and enter the repayment. The new balance shows at once.
7. **Disbursement record:** the same page keeps every payout: customer, officer, who applied, approved and paid out, till, vault or bank account, reference, receiver, amounts and accounting entry. KUDIX compares each line with the books. Compare **Totals by source** with the bank statement, the vault and the tills. Print it or save it as Excel for an audit.

### Finish a loan from the guaranteed fund

**Loans**, then **Pay off from guaranteed fund**; or the button on the loan or the balance page. KUDIX shows what finishing the loan costs today and what the fund can pay. Press **Pay off**, and make the new application from the receipt. No cash moves. **The General Manager must approve it first**; until then nothing is paid. The question ends with the business day. When the General Manager enters it, it counts at once, under that name. When the fund is too small, pay a part from it and take the rest in cash. The new loan needs its percentage in the fund again.

### Loans to a group

A group is made of customers. Each member who borrows has a loan of their own, so the amounts can differ, and every payment stands in the account of that member.

1. **Groups** (the General Manager and the accountant find it under **Customers**), then **New group**: enter the name and phone of the group. Its page opens. Search a customer under **Add a member** and press **Add**. **Remove** takes someone out; a member who still owes on the loan of the group cannot be removed.
2. **Deposit:** type the loan repayment account number of the group. Take the **processing and application fee** for the whole group. In the list of members, enter the guaranteed fund of each one. Press **Save** once for the whole list.
3. On the page of the group press **Apply for a group loan**. Enter an amount for each member who takes part. KUDIX shows beside each whether the guaranteed fund is enough, and the fee that is needed. Without them the application is refused.
4. **General Manager or accountant: More, then Approvals.** One decision for the whole group. An amount can be lowered, and an empty box leaves that member out.
5. **Payout:** open the group loan, choose the members and press **Pay out**. Each member gets a receipt.
6. **Repayments:** **Deposit** with the number of the group shows all members with what is due. **Fill in what is due** fills the list; correct what is different and save. A member can also pay alone, with their own number.

**What each member owes:** type the name of the group in the search at the top or under **Groups**. The list of groups also shows how each group is doing: owed, late, and the share of instalments paid on time.

A group cannot apply again while any member still owes. KUDIX names the members.

### A wrong entry, found after the day was closed (General Manager)

On the same day a wrong entry is reversed under **Call over**. After the day is closed only the General Manager can correct it: **Cash**, then **Transfer a wrong entry**.

The page lists the transfers of the present week, Monday to Sunday, and starts empty every week. Every transfer stays under **Reconcile** of both customers, under **Wrong entries moved**: the date, from whom, to whom, the amount and the reason.

1. Find the entry by the customer's name, account number or receipt number, and press **Move**.
2. Type the right account number. The owner of the account is shown. Choose where the money belongs: guaranteed fund, loan repayment or fee.
3. Enter the amount and what went wrong, and press **Move the money**. Both accounts are corrected today, the old entry stays visible, and the accountant and the officer are told.

### Opening the tills in the morning

Only the General Manager or the accountant opens a till. The tills are on their dashboard and under **Cash**, then **Tills**. Press **Open till** beside the officer, or **Open all tills**. The till starts with the cash that was left in it, which stands beside the name. The officer gets a notice and can take money at once. Tills open on the current business date. If that date is ahead of today, the page says so, and every entry gets the business date. You never need to close a day to open the tills.

### The dashboard of an officer

The officer sees what was received today (guaranteed fund and loan repayments), the till with its cash, the customers of the area, the running loans, what is to be collected today and who is late. **Whom to collect from** lists the customers with a **Deposit** button beside each.

### Taking money: one page for loan repayments and guaranteed fund

**The last numbers stay ready.** Under the box are the loan repayment number and the guaranteed fund number of the last customer. Press one: it goes into the box with the last three digits marked. Type the last three digits of the next customer and the customer opens. A number that nobody has stays in the box to be corrected.

1. Press **Deposit**, the bright button at the top. If the page says that your till is not open, ask the General Manager or the accountant. Type either account number of the customer. The customer opens as soon as the 12 digits are in. A name, phone number or loan number works too.
2. Check the picture and the name. The area, the officer in charge, the loan repayment still to be paid, what is due and the guaranteed fund balance are beside them.
3. Money is received in cash only. Enter the **loan repayment**, the **Guaranteed fund deposit**, the **processing and application fee**, or several of them. Compare **Total to receive** with the cash in your hand, then **Save**.
4. A green tick pops up: the money is recorded. To print a receipt, press its number in the list **Your entries today**, which also shows your totals. Then type the next number.

An amount above your till's limit goes for approval first. Finish it on the same page under **Your requests**.

### From the field to the end of the day

1. **Collect** the cash from customers of any area and enter every receipt under **Deposit**.
2. **Check** your entries on **Call over**, under your name. For a wrong entry, press **Reverse** beside it and enter the right one. No approval is needed for your own entries until the day is closed, also when your cash is already confirmed or your till is closed. If the cash is in the vault already, it is taken out of the vault again. The General Manager and the accountant get a notice.
3. **Hand the cash in** to the accountant, with the printed report if you want one.
4. **The accountant** opens **Closing**, then **Day close**. One table shows the cash of every officer. Count the cash, and when it is the amount on the screen press **Confirm cash**. The cash is then in the vault.
5. When the cash of every officer is confirmed, the accountant or the General Manager closes the day. Empty tills close together with it. Officers do not close tills.
6. A till that still holds cash is listed on the page. The accountant or the General Manager counts it and closes it there. Nobody counts their own till.

If cash is missing, look first for a wrong entry to reverse. If it is really missing, **the General Manager** presses **Cash is short** beside the officer (in **Call over** or **Day close**), enters what was counted and writes the reason. The day can then close, and the missing part waits under **Shortages and overages**. Until then the day stays open. A wrong entry can still be reversed after the confirmation, until the day is closed.

**Call over** shows the current business day only. At the top are the totals of every officer, below them a table of all entries: time, customer, account paid into (guaranteed fund or loan repayment), officer and amount. The account number is a link that opens the account under **Reconcile**. Choose an officer to see only their entries. An open page draws itself again after each new entry. After every day close the page starts empty. Older entries stay under **Reconcile**, on their receipts and in the reports.

The General Manager and the accountant can also press **Reverse** beside any entry of today. The officer gets a notice. It does not matter whether the officer's till is open.

An entry of an earlier day needs approval to reverse: open its receipt and ask.

### Two accounts in one browser

Choose your name at the top right, then **Open another account**. It opens in a new tab with an address of its own, so the two never mix. Up to five accounts can be open. Signing out closes only the one you are in.

### When the customer cannot pay

Open **More**, then **Pay a loan from the guaranteed fund**, and find the loan. Enter the amount and write why. **The General Manager must approve it.** Then the guaranteed fund and the loan repayment still to be paid go down by the same amount, and both stand in one line under **Reconcile**: **Loan paid from the guaranteed fund**. What the General Manager enters counts at once. The entry stands in the **Call over** as paid from the guaranteed fund, without cash, and a wrong one is reversed there on the same day.

### When the loan is repaid

The guaranteed fund is free again. Open **Guaranteed fund withdrawal** (officers: **Withdrawal** on the top bar; the accountant: under **Customers**), find the customer and enter the amount. **The customer must have no loan to pay**; KUDIX checks it when it is entered, when it is approved and when the cash is paid. The General Manager approves it. Then an officer pays the cash from the till, or the accountant from the vault. Who approved it cannot pay it.

### The General Manager and the accountant take money too

Open **Deposit** and enter it like an officer. A till opens by itself with the first entry; it is only for money that comes in. The cash is confirmed by the other person: the accountant confirms the cash of the General Manager, and the other way round.

### Reconcile, PAR and deposit reconciliation

- **Credit history of a customer**: open the customer, then **Credit history**. It lists current and past loans with what was borrowed, repaid and is still owed, the share of instalments paid on time, the longest delay, penalties and money taken from the guaranteed fund. Open **Instalments** under a loan for every date.
- **Reconcile a customer account**: open **Reconcile** (the General Manager and the accountant: **Customers**, then **Reconcile**) and find the customer. Choose **From** and **To**. Every guaranteed fund deposit and loan repayment between the two dates is listed with its date, receipt, amount and who entered it, with totals. It can be printed.
- **When the customer's card shows another balance**: go through the same list with the customer's receipts. A receipt that is not listed was never entered: enter it under **Deposit**. An entry that does not belong there is reversed. There is no button that simply changes a balance.
- **Can this customer get a new loan?** is on the same page. Enter the amount wanted: KUDIX says **Allowed** or **Not allowed**, and how much guaranteed fund is missing.
- **The guaranteed fund in red or green**, wherever you find a customer (the search at the top, Customers, Reconcile, Deposit and New loan application): red means below 10%, so no loan. Green shows the largest loan the guaranteed fund covers. Grey, "Held for a loan", means the guaranteed fund is enough for the loan the customer has, but another loan needs its own 10%.
- **PAR** (officers: on the top bar; the General Manager and the accountant: **Loans**, then **Officers and PAR**): everybody sees the PAR and the late customers of all officers.
- **Cash, then Deposit reconciliation**: every guaranteed fund deposit and loan repayment of all areas. Compare with the receipt and the cash, tick, and **Mark ticked as checked**, or **Report a problem**. Open to every officer, the accountant and the General Manager.

### Handing an area to another officer

Open **Areas**, choose **Edit**, choose the new officer and keep the box ticked that moves the customers and loans.

## 1. Set up once

Do these in order. The person's standard role is in brackets.

1. **Settings** (Tenant Administrator): under **Customers and transactions**, choose whether customers need approved KYC before opening an account, and whether they may use any branch.
2. **Savings products** (Tenant Administrator): add a product with its limits, interest rate, dormancy period and branches. Then add its fees.
3. **Tills and vaults** (Tenant Administrator): add a vault for each branch and a till for each teller. Every till needs a deposit limit and a withdrawal limit above zero. KUDIX suggests no amounts; your management must decide them.
4. **Tills and vaults** (Officer): use **Enter cash we already held when we started using KUDIX** to record the cash you already hold. A branch or operations manager approves it. The same page names the officer, the deputy and the limit of each vault.

Ask your accountant to check the product and fee settings before the first customer uses them.

### Permissions to add yourself

No standard role can do the following. Decide who should, then add the permission to a role under **Roles**.

| Action | Permission |
|---|---|
| Freeze an account or hold an amount | `savings_accounts.freeze` |
| Change signatories, a target or contributions | `savings_accounts.edit` |
| Ask to close an account | `savings_accounts.close` |
| Make a one-off charge | `savings_transactions.charge` |
| Export customers, accounts or transactions, including CSV statements | `customers.export`, `savings_accounts.export`, `savings_transactions.export` |
| Suspend or close a susu account, or change its route | `susu_accounts.edit` |
| Export susu accounts, statements and the report | `susu_collections.export` |
| Let a teller take susu contributions at the till | `susu_collections.create` |
| Pay out approved loans | `loans.disburse` |
| Register agents | `agents.create` |
| Change agents, their limits and commission | `agents.edit`, for the whole institution to set commission |
| Settle with agents, and ask to pay their commission | `agent_settlements.create` |

## 2. Each day

| When | Who | What |
|---|---|---|
| Morning | Teller | **My till**: count the cash and open. The count must equal the till's records |
| Morning | Accountant | **Accounts**, **Vault**, **Move cash**: ask to send cash to the till. After approval, send it. The teller counts it and accepts it in **My till** |
| During the day | Teller | **Counter**: deposits, withdrawals and transfers |
| During the day | Managers | **Approvals**: decide waiting requests |
| Afternoon | Teller | **My till**: ask to return cash to the vault. After approval, send it. The officer counts it and confirms |
| Afternoon | Teller | **My till**: count by note and coin, then close |
| Afternoon | Manager or officer | **Tills and vaults**: review any till that did not match |
| Evening | Accountant | **Day close**: close the date for the whole institution |

The date on every receipt is the **business date**. It moves only when someone closes the day.

### Where is it?

**Find a task**, in the menu under your name, lists every job, where it is done, and which role does it. The dashboard also has buttons for the jobs you do most.

| I want to | Go to | Standard roles that can |
|---|---|---|
| Add a customer | **New**, then **Customer**; or **Customers** | Customer Service, Loan Officer, Field Officer |
| Change a customer's details | **Customers**, then **Edit** in the row | Customer Service |
| Start a loan application | **New**, then **Loan application**; or **Loans** | Loan Officer |
| Approve a waiting deposit, withdrawal or transfer | **Approvals**, or the dashboard | Branch Manager, Operations Manager |
| Approve a waiting loan repayment | **Approvals**, or the dashboard | Credit Manager, Operations Manager |
| Finish the work after approval | **Counter** or **Take repayment**, under **Your requests** | The person who asked |
| See late customers of each officer | **Loans**, then **Officers and PAR** | Loan Officer (own), managers |
| Watch collectors and agents during the day | **Susu** or **Agents**, then **Field monitor** | Managers; a Field Officer sees only their own work |
| See profit, balances and accounting work | **Accounting**, then **Accounting overview** | Accountant; managers and administrators can look |

The **General Manager** role can do all of these. A menu that is missing is either outside your role or not in the institution's plan; **Find a task** says which.

### Ask the assistant

The round button at the bottom right of every page opens the **KUDIX assistant**. Type a question in your own words, or choose one it suggests. For example: *how do I take a deposit*, *who can approve a loan*, *late customers*, *find Ama*, or an account number.

- It answers for your role: it opens the right page, or names who can do the work.
- It shows only figures and customers that you may already see.
- It cannot approve, pay or change anything.
- It works out sums and dates: *15% of 2,400*, *how many days until 1 March 2027*.
- If the KUDIX team has switched on general questions, it answers anything else too: a letter to write, a word to explain, a translation, news. Such answers are marked **AI answer**. They can be wrong, so check important facts. Do not type customers' private details into them; the assistant cannot see your records in these answers.
- It is a program that matches words, not a person. If it does not understand, use other words or **Find a task**.

### Finding things, and live figures

The search box at the top finds customers, accounts, loans, receipts, agents and staff by name, number or phone. Press `/` to reach it. You find only what your role and branches let you see. Long lists have their own search box.

Every page shows **Live** and the time in the coloured band at the top, with your name and area under it. On the dashboard and the busiest lists the figures also renew themselves. New transactions appear within a few seconds without reloading the page. Choose **Today** on the chart to follow the day hour by hour. Leaving a page open does not keep you signed in.

## 3. Customers and KYC

1. Customer service adds the customer, under **New** or **Customers**. KUDIX warns about possible duplicates by ID number, phone, or name and date of birth.
2. On the customer's page, add what is missing: address, next of kin, at least one document and consent to keep their data. Then submit the KYC for review. The page lists any gaps.
3. A branch manager approves it or returns it with a reason. The person who submitted it cannot approve it.

The customer's photo appears wherever they are mentioned, so staff can recognise them. Add it on the Add customer form or on the customer's page. Until then their initials are shown. Only people who may see the customer see the photo, and a collector sees the customers of their own routes.

### Many customers at once

1. Open **Customers** and choose **Import from Excel**. Download the file, write one customer in each row, and choose it on the same page. Up to 500 customers fit in one file.
2. KUDIX checks every row like the Add customer form. Rows with a problem are left out. Rows that look like a customer you already have are left out unless you tick them.
3. Confirm. All chosen customers are saved together, or none. Each one still needs documents and a KYC review. Accounts and balances are not imported.

Changing a customer's name, date of birth, ID or group members means their KYC must be reviewed again.

## 4. Savings accounts

- Customer service requests an account; a manager approves it. The account number is then created.
- The first deposit must reach the product's opening amount.
- **Dormant** accounts accept deposits. Nothing can be taken out until a manager reactivates them.
- **Frozen** accounts accept nothing and pay nothing.
- A **hold** keeps part of a balance from being withdrawn.
- Joint accounts show who must sign. The teller confirms this at the counter.

## 5. At the counter

- Check the customer's photo and ID before paying out.
- Above the teller's limit, KUDIX sends a request to a manager. After approval the same teller completes it at the counter. **Do not take or pay cash before then.**
- **Your requests** on the counter shows each request and the names of those who can decide it. They find it under **Approvals** and on their dashboard, and press **Approve or reject**.
- A branch can have its own largest deposit, withdrawal, transfer and loan. No approval passes those limits.
- Customers of another branch are found only by their full account number.
- If a page stops responding, reopen it and check the account's latest transactions. Sending the same form again does not post it twice.
- Staff cannot serve or approve on their own account.

**Mistakes.** Nothing is deleted. The operations manager opens the receipt and asks for a reversal; a manager who did not ask approves it. A linked reversal then appears on the statement.

## 6. When a till does not match

The teller's count goes to a supervisor, never back to the teller alone. The supervisor either sends it back for a recount or accepts the difference with an explanation. Accepting records the shortage or overage in its own account for the accountant to follow up.

## 7. Closing the day

The General Manager or the accountant does this under **Closing**, then **Day close**. An officer cannot. Point at **Next business date** and a calendar opens. No date is chosen until you choose one. Saturdays and Sundays are red. Choose a red day only if you work on it.

The cash of every till must be confirmed or counted, and all cash on the way received, including collectors' handovers. **Finish these first** lists what is left. If an officer has gone, choose **Close this till**, count the cash, enter the total and say why. A count that differs waits for another person to review it. An old collector handover that nobody received can be cancelled there; the cash stays recorded with the collector. **Close day** can be pressed when the list is empty.

Choose the next working date and close. KUDIX then:

- works out interest for each calendar day up to the next date;
- pays interest and takes monthly fees when a period ends;
- marks accounts dormant and lists expired IDs and missed contributions;
- cancels counter and charge requests that were not used;
- marks missed susu contributions;
- counts loan interest, updates overdue days and adds penalties;
- compares savings, susu, loan, agent, cash and interest records with the ledger.

If anything fails, nothing changes and the same date can be closed again. **If the comparison shows a difference, stop and ask your accountant before the next day starts.**

A closed date cannot be reopened. Later corrections use the current date.

## 8. Statements and receipts

Open an account and choose **Statement**. Use the browser's Print to print it or save it as a PDF. There is also a passbook layout. **Excel** downloads it and needs the export permission.

## 9. Susu

KUDIX must include Susu in your plan. If you do not see the Susu menu, contact KUDIX.

### Set up once

1. **Susu products** (Tenant Administrator): choose how often customers pay, how many contributions make a cycle, and the commission.
2. **Staff** (Tenant Administrator): give each collector the **Field Officer** role.
3. **Routes** (Branch Manager): add a route with its area, collection days and target. Then choose its collector and the most cash they may hold.
4. Customer service opens a susu account from the customer's page. A collector can open accounts for customers they registered, on their own route.

### A collector's day

1. Open **Collect**. It lists who is due, who has missed payments and how much cash you hold. A manager can also print the **Collection sheet** from Routes.
2. For each customer, choose **Record payment**, enter how many contributions they paid and how they confirmed.
3. Show or print the receipt. Each one has its own number.
4. Open **Collector cash**, count everything and choose **Hand over**. If it differs from the records, explain why; a supervisor reviews it.
5. Take the cash to a teller of your branch.

An internet connection is needed. Collecting without one is a later addition.

### Receiving the cash

The teller opens **Collector cash**, counts the money and enters the total. KUDIX does not show the declared amount first. If the two counts differ, count again together.

### Paying out

The teller opens **Pay out** and enters the susu account number. KUDIX shows what was paid in, the commission and what the customer receives. Check the customer's identity, then choose cash or their savings account, and whether to start the next cycle.

### Following up

**Field monitor** shows the day as it happens: which collectors and agents are working, how many customers they have served, what they took, the cash they hold against their limit, and the latest entries. **Quiet** means no entry for two hours.

**Susu report** compares what was due with what was paid, shows each collector's shortages and cash held, and lists who is furthest behind.

## 10. Loans

KUDIX must include Loans in your plan.

### Set up once

1. **Loan products** (Tenant Administrator, with your accountant): set the amounts, interest, repayment, penalties and who qualifies. Then add the fees and at least one approval stage.
2. Decide who pays out approved loans and add `loans.disburse` to their role. With the three roles, everyone has it; other standard roles do not.

### From application to payout

| Step | Who | Where |
|---|---|---|
| 1. Apply | Loan officer | **New**, then **Loan application**; or the customer's page |
| 2. Add guarantors, collateral and documents, then submit | Loan officer | The application |
| 3. Assess income, costs and other debts | Loan officer or credit manager | **Assessment and decisions** |
| 4. Decide each stage | The role named in the product | **Applications**, show **Waiting for my role** |
| 5. Take any upfront fee | Teller | **Take repayment**, enter the loan number |
| 6. Check identity and pay out | Someone with `loans.disburse`, not the applicant or last approver | The loan |

**Agreement** on the loan prints the agreement: borrower, terms, schedule, guarantors, your own wording and places to sign. Write your wording under **Rules**.

### Repayments

The teller opens **Take repayment** and finds the loan. KUDIX suggests what is due. Money can come in cash, from the customer's savings or through your bank account; a second person approves bank payments. To close a loan early, use **Pay off the loan today**, not an ordinary repayment.

### When a customer falls behind

- **Officers and PAR** lists every officer with their portfolio at risk. Choose an officer to see each late customer with days late, amount overdue, start and end of the repayment, loan repayment (principal and interest in one figure, red), guaranteed fund (green), phone, address and guarantors. Follow-ups are recorded on the loan itself. Filter by days late, print the list or download it for Excel. With the three roles every officer sees all officers; in institutions with wider roles, officers see only their own customers.
- **Loans** can be filtered by days overdue, and **Loan report** shows the portfolio at risk.
- Record each call, visit and promise on the loan under **Follow-up**.
- The credit manager can ask for a charge, a new schedule or a write-off. The operations manager approves.

### After the last payment

The loan closes by itself and its guarantors are released. The credit manager releases collateral from the application and writes down who received it.

## 11. Agents

KUDIX must include Agency banking in your plan.

### Set up once

1. **Roles** (Tenant Administrator): add the agent permissions from the table in section 1. A good split is: branch managers register, the operations manager sets commission and approves, tellers settle.
2. **Agent services** (operations manager): set a commission for each service you want agents to offer. Use 0 for none.
3. **Staff** (Tenant Administrator): add the agent as a person with the **Agent** role.
4. **Agents** (branch manager): register the agent with their ID and limits. The operations manager approves.
5. **Settle with agent** (teller): take the agent's first cash into their wallet.

### What the agent does

The agent signs in on a phone and opens **Serve customers**. They choose the service, enter the customer's number, check the name and record the amount. The customer gets a receipt with the agent's name and phone.

For a withdrawal, the agent asks first and **pays only after the page says Approved**.

### Approving an agent's withdrawal

Open the request under **Approvals**, call the customer on the number shown, and ask whether they are at the agent and for how much. Reject it if you cannot reach them. Requests that are not used expire at day close.

### Following up

**Agent report** lists agents who owe money, come close to their daily limit, serve the same customer many times in a day, have several reversals, or have been quiet for 14 days. These are reasons to look, not proof of wrongdoing.

## 12. Cash between tills and branches

Cash moves the same way everywhere: **ask, approve, send, receive**. The person who asked cannot approve, and the person who sent it cannot receive it. The books change only at the last step.

| Who | Where | What |
|---|---|---|
| Accountant | **Accounts**, **Vault**, **Move cash** | Ask for cash from a bank account to a vault, from a vault to a till, another vault, the bank or another branch |
| Officer | **My till** | Ask the vault for cash, return cash to the vault, or give cash to another till |
| General Manager | **Accounts**, **Vault**, or **Approvals** | Approve or reject. An accountant can approve cash from a till |
| Sender | **Vault**, **Waiting**, or **My till** | Press **Cash was sent**. For another branch, say who carries it |
| Receiver | **Vault**, **Waiting**, or **My till** | Count, enter the amount, press **I have the cash** |

- **From the bank**: draw the cash, then record it with the number, the date and a picture of the slip. Someone else counts the cash into the vault.
- **To the bank**: press **Cash was sent**, pay it in, then press **Add bank slip**. Someone else compares the slip and confirms.
- **The cash did not arrive, or the amount is wrong**: do not receive it. Open the transfer and cancel it with a reason. The cash goes back to its sender.
- **A finished transfer was wrong**: open it and choose **Reverse this transfer**. Someone else approves.
- **Count a vault or till** (Vault): choose the place and enter how many of each note and coin. KUDIX compares after you save. If it differs, count again, then write what you found.
- **Cash differences** (Vault): the officer writes an explanation, others note what they found, one person proposes what becomes of it, and the General Manager decides. Nothing is ever taken from a salary by KUDIX.
- **Rules** (General Manager): more than one approval from an amount you choose, a stop for a till with a large open difference, and a daily count of every vault. All of them are off until you switch them on.
- **Reports**, group cash: branch cash, transfers, bank accounts, vaults, tills, loans paid out, counts, shortages and overages. Each can be printed or saved as Excel.
- **Cash book**: every movement of one till, vault or collector, with opening and closing balances. Tellers see their own.

## 13. Accounting

For accountants. The institution's plan must include **Accounting**. Read `02_FINANCIAL_POLICIES.md` section 10 first.

Start at **Accounting overview**. It shows this month's income and expenses, what you own and owe, whether the trial balance agrees, what is left to check, and a button for every accounting page.

### Set up once

1. **A second approver.** At first only the Accountant role can approve entries, and nobody approves their own unless **Settings** allows it up to an amount. Add a second accountant, or give `journals.approve` to another role.
2. **Chart of accounts**: check the starter accounts and add your own. An account can be added inside a group, and takes the type of that group.
3. **Posting accounts**: check which account each kind of transaction uses. Give a product its own account before its first customer, because the account behind customer balances cannot change afterwards.
4. **Bank accounts**: add one for each account at a bank. Each needs its own ledger account, with its cash flow set to **Cash or bank**.
5. **Opening balances**: under **Journals**, choose **New entry** and the kind **Opening balance**. If they belong to an earlier month, add that month under **Periods** first; this works only until the first month is closed. Customer and loan balances cannot be entered this way.
6. **Loan provisions**: enter the classes, days and percentages from your own policy or your regulator. KUDIX gives none.

### During the month

- **Journals**: enter bank charges, bills, salaries and other things no transaction records. An entry with many lines can be filled from an Excel file; it only fills the form, and you check it before sending. A second person approves each one under **Approvals**. To correct an entry, open it, ask for a reversal, and make a new one.
- **Bank accounts**: import the bank's Excel or CSV file, start a reconciliation with the balance on the statement, and match. Enter charges that are missing from the ledger. Then send it for approval. The first time, add the balance the account started with as a statement line.
- **Reconciliations**: record that customer, loan and cash records equal the ledger; someone else approves.
- **Shortages and overages**: decide who bears each difference and send the entry for approval.
- **Interest corrections**: change interest that was worked out wrongly and has not been paid yet.

### At the end of the month

1. On the last business day, before closing it, prepare **Loan provisions** and have them approved.
2. Close the business day.
3. Open **Closing**, then **Month/year close**, and open the month and choose to start closing. Enter the period-end adjustments, such as depreciation.
4. Work through the list on that page. Items marked **Must be done** stop the closing; the others are your decision.
5. Print the **Financial statements** and check them.
6. Close the month. It cannot be opened again.

In the last month of your financial year, close the year on the same page instead. A second person with `periods.close` approves it, and the result moves to retained earnings.

### Reading the ledger

Every account in the chart and the statements opens its ledger, every ledger line opens its entry, and most automatic entries lead to their receipt.

## 14. Fixed deposits

The plan must include **Fixed deposits**. The rules are in `02_FINANCIAL_POLICIES.md` section 11.

**Set up once:** under **Deposit products**, enter the amounts, term, yearly rate, simple or compound interest, and what happens when the money is taken out early.

1. **Fixed deposits**, **Open**: find the customer and enter the amount. **Work out the interest** shows what will be paid. Choose whether the money comes from savings or cash, and what happens at maturity.
2. A second person approves it. The deposit then has a certificate to print.
3. When it matures, open it and choose **Pay out** or **Renew**. Both need approval, on the same business day.
4. **Take the money out early** shows what the customer receives before you ask for approval.

Deposits that mature soon are listed on the page and on the dashboard.

## 15. Expenses, other income and budgets

**Set up once:** under **Categories and suppliers**, add categories (each uses one expense account), suppliers and repeating expenses such as rent.

1. **Expenses**, **Ask for an expense**: enter what it is for, the amount, any tax withheld, and attach the bill.
2. Someone else approves. Nothing is in the books yet.
3. Whoever may post opens it and chooses **Pay it**, from a till, vault or bank account, or records it as a bill to pay later.

**Other income** is entered on its own page and posted on approval. **Budgets** can be filled in by hand or with an Excel file. **Spending report** compares actual amounts with the approved budget.

## 16. Mobile money, Paystack and bank transfers

The administrator first adds a connection under **Connections** and tests it. `OPERATIONS_GUIDE.md` section 10 lists what each provider must give you.

**A customer pays in:** choose **Payments**, **New payment**, find the account or loan, and enter the amount and mobile money number. The customer approves on their own phone. **Do not give a receipt until the page says Paid.** That usually takes less than two minutes, and the page updates by itself.

**A bank transfer comes in:** record it with the bank's reference. A second person looks at the bank account and confirms it.

**Money goes out:** ask for the payout. A second person approves it, and it is then sent. If the page says **Waiting for the provider**, wait. Never pay the same amount again in another way.

| The page says | Do this |
|---|---|
| Waiting for the provider | Nothing. KUDIX keeps asking |
| Needs checking | Open it. The provider's amount, currency or reference is different, or the money could not be posted. The page shows what is possible |
| Failed or Expired | Start again if the customer still wants to pay. If the money arrives late, KUDIX finds it |

**Each week,** under **Provider reconciliation**, import the provider's report and look at every line that does not match. Record there the money that moved between the provider and your bank.

## 17. Birthday wishes by SMS

**Customers get an SMS on their birthday, and at no other time.** There is no SMS for deposits, repayments, loans or changes to their details. If a customer wants proof of a payment, print the receipt.

**KUDIX sets SMS up for you.** There is no key to enter and no contract to make. Click your name at the top right, then **SMS**. The page shows whether SMS is on, and the name customers see.

1. The SMS comes from **the name of your institution**, not from KUDIX. Phones show at most 11 letters, so a long name is shortened. Ask KUDIX if you want another short form.
2. Under **Which SMS go out**, birthday wishes to customers and to staff are ticked. Untick what you do not want and choose **Save choice**. **Wording** changes the text.

**A customer gets the wish when** all of this is recorded: the phone number, the date of birth, and that the customer agreed to it. Tick the agreement when you add the customer, or record it later on the customer's page under **KYC**. It goes out once a year, after 8 in the morning.

- **Staff** get a wish too when their date of birth and phone number are entered under **Staff**. Tick **Notices at the bell** on the SMS page to send bell notices, such as requests to approve, to staff phones as well.
- **Cost:** a long message counts as two.
- **Messages** holds the texts and the delivery log, which shows what was sent and why something was not.

Staff see their own notices under the bell at the top.

## 18. Customers have no online access

Only staff use KUDIX. A customer who wants to know a balance visits or calls you. Check who they are, then look it up under **Balance check**.

## 19. Reports and trends

**Reports**, **All reports** holds 30 reports on customers, savings, loans, cash and accounting. Filter by date, branch, product, staff or customer, then print, save as PDF, or download for Excel or as CSV. You see only what your role and branches allow. Every download is recorded in the audit log.

**Excel on other pages.** The green button **Excel** stands above the list, at the right end of its heading: customers, accounts, transactions, loans, applications, call over, groups, credit officers, cash, staff, branches, areas, chart of accounts, budgets, other income and more. The file holds the list as you see it, so filter first. Amounts are numbers you can add up. The button only shows for people who may download that list; the General Manager decides this under **Roles**.

**What starts empty each day.** The latest entries on the dashboards, **Your entries today** on Deposit, and the call over show the current business day only. After the day is closed they are empty again. The entries themselves stay under **Reconcile**, **Transactions** and in the reports.

**Light or dark.** The moon beside the bell makes the pages dark, the sun makes them light again. Your browser remembers it. Printed paper is always light.

**12-month trends** shows savings, lending, income and new customers by month, each with its figures in a table.

These reports help you run the institution. They are **not** returns to the Bank of Ghana or the tax authority.

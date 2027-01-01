# Running the KUDIX Platform

For KUDIX's own staff. Complete [SETUP_SECURITY.md](SETUP_SECURITY.md) first.

## 1. First-time steps

1. Sign in as Super Admin and open **Settings**. Enter KUDIX's billing name, contact details and tax rate. The tax rate is 0 until you set one; confirm the right rate with your accountant.
2. Open **Plans**. Enter prices, trial days, grace days, limits and modules for each plan you sell, then tick **Available for new subscriptions**. A plan cannot be activated without both prices and all four limits.
3. Schedule the jobs (section 2).
4. Open **Institutions** and choose **Add institution**.

## 2. Schedule the jobs

| Job | How often | What it does |
|---|---|---|
| `jobs\subscriptions.php` | Daily, shortly after midnight, Ghana time | Issues renewal invoices, marks overdue ones, moves expired institutions through grace to read-only, and writes the emails about it |
| `jobs\payments.php` | Every minute | Asks providers for the result of waiting payments and posts the paid ones |
| `jobs\messages.php` | Every minute | Sends emails to institutions and birthday wishes to customers, and waiting SMS and email to staff; tries again up to five times. Writes birthday wishes once an hour, between 8 in the morning and 8 in the evening |
| `jobs\cleanup.php` | Daily | Removes old technical records; see [INCIDENTS_AND_RETENTION.md](INCIDENTS_AND_RETENTION.md) section 8 |
| `tools\backup.php` | Daily | [BACKUP_AND_RECOVERY.md](BACKUP_AND_RECOVERY.md) |

Running a job more often than needed changes nothing extra, and two runs of one job never overlap.
Windows, in a Command Prompt opened as administrator:

```
schtasks /Create /TN "KUDIX subscriptions" /SC DAILY /ST 00:15 /TR "W:\xamp\php\php.exe W:\xamp\htdocs\kudix\jobs\subscriptions.php"
schtasks /Create /TN "KUDIX cleanup" /SC DAILY /ST 01:00 /TR "W:\xamp\php\php.exe W:\xamp\htdocs\kudix\jobs\cleanup.php"
schtasks /Create /TN "KUDIX payments" /SC MINUTE /MO 1 /TR "W:\xamp\php\php.exe W:\xamp\htdocs\kudix\jobs\payments.php"
schtasks /Create /TN "KUDIX messages" /SC MINUTE /MO 1 /TR "W:\xamp\php\php.exe W:\xamp\htdocs\kudix\jobs\messages.php"
```

On a computer where people also work, use `php-win.exe` instead of `php.exe`, so that no black window flashes every minute.

Linux cron, using your own paths:

```
15 0 * * * php /var/www/kudix/jobs/subscriptions.php
0 1 * * * php /var/www/kudix/jobs/cleanup.php
* * * * * php /var/www/kudix/jobs/payments.php
* * * * * php /var/www/kudix/jobs/messages.php
```

Without the messages job, SMS wait until someone chooses **Send waiting SMS now** on the page **SMS** of the institution; that page warns when messages wait longer than five minutes. Emails to institutions wait for **Send waiting now** in the same way, and **no birthday wishes are written at all**.

Run each command once by hand to check it. The platform dashboard warns when the subscription job has not finished in the last 36 hours. Errors are in the private `logs` folder.

## 3. Add an institution

The form takes the institution's details and, if you have it, its logo (PNG or JPG, up to 2 MB). It creates the institution, its head office, standard roles, starter chart of accounts, the 25 standard loan products, first administrator and subscription. If any part fails, nothing is saved.

An invitation link for the administrator is shown **once**. Send it through a channel you trust. If it is lost or expires, open the institution and create a new one. This works only until the administrator has activated the account.

KUDIX gives the institution code by itself: 100 for the first institution, then 200, 300 and so on. It is shown when the institution is created, and cannot be changed later, because staff use it to sign in. An email address, a phone number, a registration number and a licence number belong to one institution only.

To change anything else, open the institution. The first panel is its **Institution profile**: correct the details, choose a new logo or remove it, then **Update institution**. The institution chooses its colour itself. Every other change under its own **Settings** comes to you first: open **Change requests** in the top bar (the number shows how many wait), compare **Now** with **After approval**, then **Approve**, or **Refuse** with a reason. The institution sees the reason. The panel also shows the sign-in addresses for its staff and customers. Whoever opens them sees the institution's logo beside the KUDIX logo.

Send the administrator [INSTITUTION_GUIDE.md](INSTITUTION_GUIDE.md) with the link.

## 4. Subscription rules

| Event | Result |
|---|---|
| Trial starts | Full access, free, for the plan's trial days |
| Invoice lead time before a period ends (default 7 days) | An invoice for the next period is issued, due on that period's first day |
| Last 7 days of a period, and during grace | The institution's administrators see a reminder on every page. No email is sent for this |
| Invoice paid in full | Access is extended to the end of the invoiced period |
| Part payment | Recorded, but access is not extended |
| Period ends unpaid | Grace: full access for the plan's grace days |
| Grace ends unpaid | Read-only: staff can sign in, view and export. Nothing is deleted |
| Renewal after read-only | Issue an invoice from **Subscriptions**. Its period starts that day; the old unpaid invoice is voided |
| Plan changed | New limits apply at once. The new price starts with the next invoice, with no part-period charge or refund |
| Move to a smaller plan | Refused while current use is above its limits |
| Plan price edited | Affects new subscriptions only; existing ones keep their agreed price |
| Cancelled | Access continues to the end of the paid period, then read-only without grace |
| Suspended by KUDIX | Staff are signed out at once. Only a person can lift it; a payment does not |

A monthly period that starts on the 31st ends the day before the next month's last day, and later periods follow from there. For example, 31 January to 27 February, then 28 February to 27 March.

## 5. Payments

Open the invoice and record the amount, date, method and the bank or mobile money reference. Payments are entered by hand; online collection is not connected.

- Overpayments and repeated references are refused.
- A payment is never edited or deleted. **Reverse** adds an opposite entry with a reason and withdraws the access that payment gave.
- These records are KUDIX's own income. They never enter an institution's accounts.

## 6. Institution status

| Action | When |
|---|---|
| Suspend | Any operating institution; a reason is required |
| Reactivate | Returns it to the status its subscription allows |
| Archive | Suspended institutions only; type the institution code to confirm. Records are kept |
| Restore | Returns an archived institution to suspended |

## 7. Support access to an institution's records

KUDIX staff cannot see an institution's records by default.

1. A staff member requests access, giving a reason, the areas needed and a time limit.
2. The institution approves or refuses it on its own **Support** page.
3. Only that staff member can look, only at the approved areas, and only until the time runs out. They cannot change anything.
4. Every page opened appears in the institution's own audit log. Either side can end access early.

The available areas are institution setup and the audit log. Later phases add others.

## 8. Platform team

Invite each person separately; never share accounts. Passwords last three months here too. Nobody can suspend themselves, give someone more access than they have, or manage a more powerful account. The last Super Admin cannot be removed.

## 9. Maintenance mode

Turning this on in **Settings** stops new institution sign-ins. People already signed in keep working, and KUDIX staff can still sign in.

Below it, **Security** decides whether KUDIX staff must use two-factor sign-in, and whether institutions get reminder emails before their subscription ends.

**System health** in the menu shows whether the scheduled jobs run, messages and payments that wait, the database, free space, program errors, server settings and platform accounts without two-factor sign-in. Look at it daily.

## 10. Provider catalogue

**Providers** lists the payment and message services that institutions may connect. All are off at first. Switch one on only after the business agreement for it exists. Each institution then enters its **own** keys under **Administration**, **Connections**. KUDIX staff never see them.

What an institution needs before it can use a provider:

| Provider | From the provider |
|---|---|
| MTN Mobile Money | A merchant agreement in Ghana, approval to go live, a subscription key, API user and API key for each of Collections and Disbursements, the name of the target environment, and permission for the server's internet address if MTN asks for it |
| Paystack | An approved Ghana business account, the secret key, transfers switched on for payouts, and the alert address entered in its settings |
| Telecel Cash, AT Money | A merchant contract with API documents. The connection is filled in from those documents: addresses, field names and the words that mean paid or failed |
| SMS gateway | One account of KUDIX for all institutions, with credit, the API key and the address for sending. **The Super Admin enters them once** under **Administration**, then **SMS**; institutions cannot. Every SMS carries the name of the institution as its sender, at most 11 letters. Most providers must approve each name first, so ask for it when an institution joins. The short names stand on the same page. KUDIX prepares the call for Arkesel, mNotify and Hubtel from the address, for links that contain the phone and message, and otherwise sends JSON with the key as a bearer token; other details can be corrected under **Technical settings** there. None of these has been tried with a real account |
| Email server | Server name, port, username and password |

Start with the provider's **test** environment. Send one small payment each way, and compare it under **Provider reconciliation**, before customers use it.

## 11. General questions in the assistant

The assistant always answers questions about KUDIX, figures, sums and dates by itself. To let it answer **any** question, connect a Claude account of your own:

1. Create an account at `console.anthropic.com`, add credit, set a monthly spending limit there, and create an API key.
2. In KUDIX open **Administration**, then **Assistant**. Enter the key, set **Answer general questions** to **On** and save.
3. Press **Test the connection**.

- **Model.** Opus gives the best answers. Sonnet costs about half as much, and Haiku a small fraction. In December 2026 the prices for a million tokens read and written were $4 and $20 for Opus 5.6, $2 and $10 for Sonnet 5.6, and $0.10 and $0.50 for Haiku 5.5. An internet search costs one US cent more.
- **Limits.** 30 questions a day for one person and 500 for everyone together, unless you change them. The page shows how many were asked.
- **Who may ask.** Your team and the staff of institutions at first. Customers only after you tick them, because every question costs you money.
- **Privacy.** General questions leave Ghana and may be kept by Anthropic for up to 30 days. KUDIX takes customers' names and numbers out first and never sends records, but people can still type private things. Tell the institutions before you switch it on, and ask your legal adviser whether the Data Protection Act asks for more.
- **Wrong answers.** An AI can be mistaken. Staff must check facts, laws and rules before they act on them.

To stop it, set it to **Off** or remove the key.

## 12. Rerun the tests

Each test needs a freshly imported database whose name ends in `_test`:

```
W:\xamp\php\php.exe -d extension=gd tests\saas_test.php
```

`PROGRESS.md` lists all tests. Never run them against a database with real records; they refuse other names.

## 13. Emails to institutions

KUDIX writes to the email address in the institution's profile. Correct it there if it is wrong.

| Kind | When |
|---|---|
| Plan, invoices and payments | Invoice issued or cancelled, payment received or reversed, plan changed, subscription cancelled or resumed, 7, 3 and 1 days before the end, start of the grace days, read-only, ended |
| The account | Opened, details changed, email address changed (the old address is told too), new invitation, suspended, active again, archived, restored |
| Support | Reply to a ticket, new status, access to records asked for, approved, refused, ended |
| Announcements | When **Also send it to the email address of each institution** is ticked. One with a later start is sent at that time; withdrawing it stops emails that have not left |
| Staff and connections | Someone in the institution adds staff, changes their role or status, or changes a connection to a provider |

**Set it up once:** open **Support**, then **Emails to institutions**. Enter the server, username and password of your email provider and choose **Save and test**. Password links use the same server. A mail server in `kudix.json` comes first; then the page only shows it.

The page lists every email with its status. **Send again** repeats one that failed. **Stop** keeps a waiting one from leaving. You can switch off each kind; the reminders before a period ends have their own switch under **Settings**.

**The contact form** on About KUDIX uses the same mail server. Open **Support**, then **Contact messages**, and enter the address that should get every message; KUDIX sends a test there. Choosing **Reply** in your mail program answers the visitor if an email address was given. Messages wait on that page until both the address and the mail server are entered. **Mark answered** takes a message out of the red count.

Without a mail server, a practice copy saves emails in the private `outbox` folder and marks them **Saved only**. In production they wait up to three days, then fail. **System health** shows late and failed ones.

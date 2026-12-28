# Incidents and Keeping Records

Two duties of whoever runs KUDIX: to act quickly when something goes wrong, and to keep records for the right time. Fill in the names and numbers marked **to be entered** before the first real customer.

## 1. Who does what

| Role | Name and phone |
|---|---|
| Leads the response, decides on closing the system | to be entered |
| Looks after server and database | to be entered |
| Speaks to customers, regulator and press | to be entered |
| Legal adviser | to be entered |
| Hosting company, internet provider | to be entered |
| MTN, Paystack, bank, SMS provider: fraud desks | to be entered |

Print this page. It is no use on a server that is down.

## 2. How serious is it?

| Level | Examples | Act |
|---|---|---|
| **High** | Money leaves without approval; someone sees another institution's or customer's records; a break-in; an administrator's account taken over; books that no longer agree | At once, day or night |
| **Medium** | One staff account misused; a lost phone or laptop with an open session; a provider connection misused | The same day |
| **Low** | Many wrong passwords for one person; a failed job; one message sent to the wrong person | The next working day |

## 3. The first hour

1. **Write down** the time, who noticed it and what they saw. Keep writing: every step, with the time.
2. **Limit the damage**, with the smallest step that is enough:

   | What happened | Step in KUDIX |
   |---|---|
   | A staff account is misused | **Staff**, open the person, **Suspend**. They are signed out at their next click |
   | A customer's online access is misused | **Customer**, **Online access**, **Stop access** |
   | A savings account is at risk | Open the account and freeze it |
   | An agent is misused | **Agents**, open the agent, **Suspend** |
   | A provider connection is misused | **Administration**, **Connections**, switch it off. Then cancel the keys **on the provider's own site** |
   | Someone at one institution | KUDIX staff: open the institution, **Suspend** |
   | KUDIX support access is misused | The institution's **Support** page, end the access |
   | The server itself is broken into | Disconnect it from the internet. Do not switch it off |

3. **Do not** delete, repair or restore anything yet. Do not write to the suspected person.
4. **Save the evidence**: a backup (`BACKUP_AND_RECOVERY.md`), a copy of `kudix_private\logs`, the web server's own logs, and an export of the **Audit log** for the days concerned.

## 4. Find out what happened

- **Audit log**: sign-ins, changes, approvals, exports and every record KUDIX support opened, with person, time and address. Nobody can change it from within KUDIX.
- **Payments**: every notice and status answer of a payment, with its time.
- **Reports**: **Journal listing** for reversals and **Teller balancing** for till differences.
- **Reconciliations**: shows whether customer records and the ledger still agree.
- An error page shows a number. The same number stands in `kudix_private\logs`, with the detail.

Money that was posted wrongly is corrected with a **reversal**, approved by a second person. Never change the database by hand.

## 5. Put it right

1. Close the way in: update the software, change passwords, take away a right.
2. After a break-in, change **all** of these: the database passwords, provider keys, mail password, server passwords, and the passwords of all administrators. Turn on two-factor sign-in for everyone with approval rights.
3. **The encryption key in `kudix.json`** protects saved provider passwords and two-factor sign-ins. If someone may have read it, change it, then enter all connections again and let everyone set up two-factor sign-in again.
4. Bring customers' balances in order before you open again, and prove it under **Reconciliations**.

## 6. Tell those who must know

Decide **with your legal adviser**, on the first day, whether and by when to inform:

- the Data Protection Commission and the people whose data was seen (Data Protection Act, 2012, Act 843);
- the Cyber Security Authority (Cybersecurity Act, 2020, Act 1038);
- the Bank of Ghana or the body that supervises your licence;
- the Financial Intelligence Centre, if money laundering is suspected. Then do not warn the customer;
- the police, your insurer, payment providers and the institutions that use your platform.

This document gives no deadlines, because they depend on your licence and on what happened. Ask, and enter them here.

## 7. Afterwards

Within two weeks, write one page: what happened, when it was noticed, what was lost, what worked, what will change, by whom and by when. Practise one invented case a year.

## 8. How long KUDIX keeps things

**Never deleted by KUDIX:** customers and their documents, accounts, transactions, receipts, loans, deposits, expenses, journals, approvals, payments, messages sent, support tickets, invoices and the audit log. Closing an account, a customer or an institution changes the status only.

**Removed automatically**, because they are technical:

| Record | Kept for | Removed by |
|---|---|---|
| Sign-in attempts, ended sessions | 90 days | `jobs\cleanup.php` |
| Old password and invitation links | 30 days after they end | `jobs\cleanup.php` |
| Marks against sending a form twice | 90 days | `jobs\cleanup.php` |
| Notices from providers, once handled | 180 days | `jobs\cleanup.php` |
| Error logs | 90 days | `jobs\cleanup.php` |
| Notices inside KUDIX | 180 days | Day close |
| Phone banking sessions | 30 days | Day close |
| Backups | As set with `--keep` | `tools\backup.php` |

**For the owner to decide.** The law sets how long financial, tax and customer identification records must be kept, and also that personal data must not be kept longer than needed. KUDIX sets no such period and has no function to erase a customer. Ask your legal adviser for the periods that apply to your licence, and enter them here:

| Record | Keep for | Decided by, on |
|---|---|---|
| Accounts and transactions | to be entered | |
| Customer identification documents | to be entered | |
| Customers who were registered but never opened an account | to be entered | |
| Audit log | to be entered | |
| Month-end backups | to be entered | |

A request from a customer to see or correct their data: print the customer's page and statements, or correct the details in KUDIX. Answer a request to erase data only after legal advice, because financial records normally have to be kept.

## 9. Regular checks

| When | Check |
|---|---|
| Daily | Last night's backup is there; the platform dashboard shows no failed job; **Payments** shows nothing under **Needs checking** |
| Weekly | Backup opened with `--check`; the **Audit log** and **Teller balancing** read by someone who does not post |
| Monthly | Staff list and roles: does everyone still need what they have? **Reconciliations** approved |
| Every 3 months | Restore practised; updates for PHP, MySQL and the web server installed |
| Yearly | One invented incident practised; an outside security test |

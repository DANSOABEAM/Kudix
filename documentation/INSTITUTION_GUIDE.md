# Setting Up Your Institution

For the administrator of a savings or microfinance institution that uses KUDIX. You need the **Tenant Administrator** role.

## 1. First day

1. Open the invitation link you were sent, choose a password and sign in with your institution code and username.
2. Open **My security** and turn on two-factor sign-in.
3. Open **Settings**. Check your institution's details, then add your logo, main colour and receipt wording.
4. Open **Branches** and add your other branches. Your head office already exists.
5. Open **Staff** and add each person. Give everyone their own account; never share one.
6. Add a second administrator, so that one absence cannot lock you out.

**Your logo:** under **Settings**, **Logo and colour**, choose a PNG or JPG and press **Upload logo**. A PNG without background looks best; empty borders are cut off for you. From then on it stands beside the KUDIX logo on every page, on the sign-in page of devices your people have used, and on all receipts, statements, certificates, agreements and reports, printed or as Excel file. A new logo also appears when an old receipt is printed again.

The dashboard lists the steps that are still open. When your staff are ready, continue with `DAILY_BANKING_GUIDE.md` to set up savings products, vaults and tills.

## 2. Branches

- The branch code cannot be changed later, so choose it carefully.
- Choose a branch manager from the active staff assigned to that branch. This records who is in charge. It does not give them permissions; give them the **Branch Manager** role as well.
- **Suspend** a branch to pause it. Nobody new can be assigned there.
- **Close** a branch only after moving its staff, customers, accounts, loans and cash. The page tells you what is left. A closed branch can be reopened.
- The head office cannot be suspended or closed.

**Limits of this branch** sets the largest deposit, withdrawal, transfer and loan there. Nothing above them can be done, even with approval. Empty means no limit.

Your plan limits how many branches and staff you can have. Contact KUDIX to change your plan.

## 3. Staff

**Security check**, under **Administration**, shows who has no two-factor sign-in, unused accounts, sensitive changes, failed sign-ins and exports.

Choose where the person can work, their home branch and their role. You then receive an invitation link, shown **once** and valid for 48 hours. Send it through a channel you trust. If it is lost, open the person's page and create another.

| Situation | What to do on the person's page |
|---|---|
| Forgot their password | **Create password reset link**, valid for 1 hour |
| Locked after wrong passwords | **Unlock now**, or wait for the lock to end |
| Lost the phone used for two-factor | Confirm who they are, then **Turn off two-factor sign-in** |
| Covering for a colleague | Give the role with an **Until** date; it stops by itself |
| Suspected misuse, or long absence | **Suspend**. They are signed out at once |
| Has left | **Suspend**, then **Archive**. Their records are kept and their place in your plan is freed |
| Has returned | **Restore**, then **Reactivate** |

## 4. Roles

A role is a set of permissions. You start with standard roles, and you can change them or create your own by copying one. A change to a role affects everyone who holds it from their next click.

Each time you give a role, you also choose which records it can reach:

| Reach | The person works with |
|---|---|
| Own records | Only what is theirs, such as a teller's own till |
| Assigned branches | The branches ticked on their staff page |
| Whole institution | Every branch |

**General Manager** holds every permission. It suits an owner who needs to see and do everything. Nobody has it at first: an administrator gives it to someone else on that person's staff page. Its holder still cannot approve their own requests. Because one person then controls both staff and money, give it to as few people as possible and have someone else review the **Audit log**.

Make sure that **two people** can approve accounting entries, because the person who made an entry cannot approve it, except within the amount allowed in **Settings**. Only the Accountant role can approve at first: add a second accountant, or give `journals.approve` to another role.

## 5. Safeguards you cannot switch off

- Nobody can change their own roles, branches or status, or edit a role they hold. Ask another administrator.
- Permission to manage settings, branches, staff, roles, the audit log, KUDIX support access or integrations can be given only by someone who already has it.
- Someone limited to certain branches can manage only staff who work entirely in those branches. They cannot change settings or roles.
- At least one active administrator with whole-institution reach and no end date must remain.

An administrator can appoint a teller without being able to handle money. For that protection to work, **do not give administrators teller or approval roles**. Have someone other than the administrator review the **Audit log** regularly, especially new accounts, role changes and password links.

## 6. Settings

- **Institution profile** holds your name, address, contacts and logo. Change them and choose **Update institution**. Your logo then stands beside the KUDIX logo on every page, receipt and report, and on the sign-in pages of your staff and customers.
- **Sign-in security** applies to all your staff.
- **Approving your own entries** is off. Normally one person enters and another approves. If you are too small for that, you can allow one person to do both up to an amount you choose. The page counts how often it has been used.
- **Customers and transactions** decides whether customers need approved KYC before opening an account, and whether they may use any branch.
- **SMS settings**, its own page under **Administration** and under your name, takes the API key, URL and sender ID of your SMS provider, and the list of messages that go out. Most are ticked from the start. Messages about frozen accounts and held amounts are not, because a customer under investigation should not be warned
- **Birthday wishes** go by SMS to customers who agreed to SMS and to staff. Enter the date of birth and phone number of your staff under **Staff**. Untick the wishes under **SMS settings** if you do not want them
- **Emails from KUDIX** about your plan, invoices, support, staff changes and announcements go to the email address in your **Institution profile**. Use an address that someone reads every day
- **Rules and reminders**, its own page under **Administration**, sets when customers are reminded of repayments, deposits about to mature, missed contributions and a low balance; your public holidays; and the wording of loan agreements. Messages go out only for the kinds switched on under **Messages**.
- **Business date** is shown on the dashboard. It moves forward when someone with permission uses **Day close**.

## 7. If your subscription ends

After the grace period your institution becomes read-only. You can sign in, view and export your records. You can also still suspend staff, remove roles and turn off two-factor for someone. Other changes wait until the subscription is paid.

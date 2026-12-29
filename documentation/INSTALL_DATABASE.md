# Installing the KUDIX Database

`database/database.sql` is the complete schema. It never drops anything, and stops if its tables already exist.

## 1. Import with phpMyAdmin

1. Start Apache and MySQL in the XAMPP Control Panel.
2. Open `http://localhost/phpmyadmin`.
3. Select **New**, enter `kudix`, choose collation `utf8mb4_unicode_ci`, and select **Create**.
4. Select the new **kudix** database in the left panel.
5. Open the **Import** tab and choose `W:\xamp\htdocs\kudix\database\database.sql`.
6. Leave the format as SQL and foreign key checks enabled, then select **Import**.

If the import fails partway, note the error, drop the incomplete database, create it again and retry. Only do this while the database holds no real data.

## 2. Verify the import

Run these in the **SQL** tab:

| Query | Expected |
|---|---|
| `SELECT version FROM schema_versions ORDER BY id DESC LIMIT 1;` | `1.3.5` |
| `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE();` | `142` |
| `SELECT COUNT(*) FROM information_schema.triggers WHERE trigger_schema = DATABASE();` | `91` |
| `SELECT COUNT(*) FROM permissions;` | `218` |
| `SELECT COUNT(*) FROM tenants;` | `0` |

Then run the automatic test from a command prompt:

```
cd /d W:\xamp\htdocs\kudix
W:\xamp\php\php.exe tests\schema_test.php
```

It connects as `root` with no password by default. To change this, set `KUDIX_TEST_DSN`, `KUDIX_TEST_USER` and `KUDIX_TEST_PASS` first. The test removes its own rows and refuses to run once a tenant exists.

## 3. Create the application's database user

The application must not use `root`. Run this as `root` with your own strong password:

```sql
CREATE USER 'kudix_app'@'localhost' IDENTIFIED BY 'your-own-strong-password';
GRANT SELECT, INSERT, UPDATE, DELETE ON kudix.* TO 'kudix_app'@'localhost';
```

These privileges are enough to run the application, but not to remove triggers or empty tables. `tools\setup.php` stores the password in a private file outside `htdocs`.

## 4. Hosting notes

- The import account needs the `CREATE`, `ALTER`, `INDEX`, `REFERENCES` and `TRIGGER` privileges, plus `SELECT`, `INSERT` and `UPDATE`.
- With binary logging on, some hosts refuse triggers until an administrator sets `log_bin_trust_function_creators = 1`.
- Triggers run with the rights of the account that imported the script. Do not delete that account later.
- Backups: [BACKUP_AND_RECOVERY.md](BACKUP_AND_RECOVERY.md). A backup without triggers would lose the protection of posted records; the KUDIX tool refuses to make one.

## 5. What is included

Permissions, role templates, a starter chart of accounts, accounting mapping keys, inactive plans without prices, inactive providers and default settings.

There are no logins. `tools\setup.php` creates the first Super Admin; see [SETUP_SECURITY.md](SETUP_SECURITY.md).

## 6. Upgrade an existing database to 1.4.0

Version 1.1.0 came with Phases 11 to 13. A database installed before them needs it for provider payments, messages, phone banking and online access. New installations have it already.

Version 1.2.0 (2026-12-27) adds the table for emails to institutions and the date of birth of staff. In institutions that already use SMS it also switches on the new messages, except those about frozen accounts and held amounts. Until the upgrade, KUDIX goes on working, but it writes no emails to institutions and no birthday wishes to staff.

Version 1.3.0 (2026-12-28) adds the guaranteed fund, areas with their cashiers, guarantors of customers and deposit reconciliation. Every existing customer gets the two account numbers and an empty guaranteed fund account. Existing staff keep their roles; the General Manager's role is added to the standard ones. The upgrade sets no guaranteed fund percentage: enter it on each loan product before the next application.

Version 1.3.1 (2026-12-28) adds one table, for the amounts that cashiers send to the bank. Upgrade the database before copying the new pages; the call over report needs the table.

Version 1.3.2 (2026-12-28) lets cashiers send cash to the bank with a slip that the accountant receives. Upgrade the database before copying the new pages. Amounts noted under 1.3.1 moved no money; they stay as cancelled records.

Version 1.3.3 (2026-12-28) splits bank slips into guaranteed fund and loan repayments. Upgrade the database before copying the new pages.

Version 1.3.4 (2026-12-28) adds a table for comparing customer balances with their cards, and gives the roles General Manager and Accountant more rights: both make loan applications and reverse wrong entries of the day, and the accountant adds customers and approves loans. Roles that an institution built itself stay as they are. Upgrade the database before copying the new pages.

Version 1.3.5 (2026-12-28) adds the agent of an area, and lets cashiers and accountants approve KYC. Bank slips are no longer used; cash is handed in and confirmed. Finish slips that still wait before the upgrade. Upgrade the database before copying the new pages, and copy `.htaccess` too: it gives each account that is open in one browser its own address. On a server without Apache's rewrite rules, one account at a time can be open in a browser.

Version 1.3.6 (2026-12-28) records missing cash that the General Manager accepted. Upgrade the database before copying the new pages.

Version 1.3.7 (2026-12-29) closes the online sign-ins of customers, takes online access and phone banking out of the plans, and switches off every customer message except the birthday wish. Waiting messages of other kinds are held back. Nothing is deleted and no table changes. After copying the new pages, delete the folder `customer_portal` and the files `webhooks/ussd.php`, `tenant/portal_access.php` and `tools/blocks/PORTAL.php` from the server.

Version 1.3.8 (2026-12-29) renames the guarantee fund (GF) to guaranteed fund: the product, its ledger account and the description of the cashier role. A name that an institution chose itself stays, and so does the text of old entries. No table changes.

Version 1.4.0 (2026-12-29) adds loans to groups, the processing and application fee that is paid before a loan is applied for, and the transfer of a wrong entry after its day is closed. In institutions with the three roles, processing fees that were taken from the loan are from now on paid first; insurance stays as it was. Loans that were already approved keep the old way. The General Manager gets the permission `fund_transfers.create`, and each institution a ledger account **Transfers between accounts**. Upgrade the database before copying the new pages.

Since 2026-12-27 new installations offer SMS to institutions from the start. In an older one, switch it on once in the platform area under **Providers**, **SMS gateway**. No table changed.

1. Make a backup and check it.
2. Stop Apache and the scheduled KUDIX jobs.
3. Look first; this changes nothing: `W:\xamp\php\php.exe tools\upgrade_database.php --check`
4. Make the changes: `W:\xamp\php\php.exe tools\upgrade_database.php --admin-user=root`
5. Start Apache and the jobs again.

The same steps bring any older version to 1.3.5. The tool only adds; it removes no records. Running it twice does no harm.

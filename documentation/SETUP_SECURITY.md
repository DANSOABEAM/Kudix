# Setting Up Sign-in and Security

Complete [INSTALL_DATABASE.md](INSTALL_DATABASE.md) first, including the `kudix_app` database user.

## 1. Image handling (recommended)

Logos and photos can be uploaded without this step: KUDIX then keeps only the parts of a file that draw the picture and drops everything else. With PHP's `gd` extension it also redraws each picture and makes small copies, so that lists with photos load faster.

1. Open `W:\xamp\php\php.ini`.
2. Change `;extension=gd` to `extension=gd` and save.
3. Restart Apache in the XAMPP Control Panel.

## 2. Logos

The KUDIX logo is `assets\images\logo.png`. Each institution's own logo is uploaded when it is created, on its profile, or by the institution under **Settings**, and KUDIX shows the two side by side. On sign-in pages the institution's name appears when its code is typed. After 30 wrong codes or passwords from one internet address in 15 minutes these pages no longer answer, so nobody can try out codes to find institutions.

## 3. Run the setup tool

```
cd /d W:\xamp\htdocs\kudix
W:\xamp\php\php.exe tools\setup.php
```

It asks for the environment, KUDIX address, database details and the first Super Admin's name and email. It then prints a link that works once, for 60 minutes, to choose a password. No password is ever preset.

If the link expires or the password is lost:

```
W:\xamp\php\php.exe tools\setup.php --new-link admin@example.com
```

## 4. The private folder

Setup creates `W:\xamp\kudix_private`, outside the web folder:

| Item | Contents |
|---|---|
| `kudix.json` | Database credentials and the encryption key |
| `uploads\` | Customer documents, separated by tenant |
| `sessions\` | Session files for each portal |
| `logs\` | Detailed errors, by date |
| `outbox\` | Development only: messages that would be emailed |
| `backup.key`, `backup.cnf` | For backups; see [BACKUP_AND_RECOVERY.md](BACKUP_AND_RECOVERY.md) |

**Back up `kudix.json` securely.** Without its encryption key, saved two-factor and integration secrets cannot be read. To use another location, set the `KUDIX_PRIVATE` environment variable for Apache and the command line.

## 5. Addresses

| Portal | Address |
|---|---|
| Institution staff | `http://localhost/kudix/tenant/login.php` |
| KUDIX staff | `http://localhost/kudix/super_admin/login.php` |

Customers have no sign-in. Institution sign-in needs an institution. See [OPERATIONS_GUIDE.md](OPERATIONS_GUIDE.md) to create one.

## 6. How it works

- **Sign-in:** five failures lock an account for 15 minutes; tenants can change both values. Thirty failures from one internet address in 15 minutes block that address temporarily.
- **Sessions:** recorded in the database, so suspending a person or tenant ends access at their next click. Platform sessions end after 20 idle minutes or 8 hours. Tenants set their own limits; the defaults are 30 minutes and 12 hours.
- **Permissions:** checked on every page load, form, export and download.
- **Two-factor sign-in:** optional, or required by a tenant setting. The authenticator app scans a QR code, or the setup key is typed in. In production it is required for KUDIX staff unless **Settings**, **Security** says otherwise.
- **Password again:** sensitive changes ask for the password again when it was last entered more than 15 minutes ago.
- **Notices to the owner of an account:** a sign-in from a new device, and an account locked after wrong passwords.
- **Remembered institution:** after a sign-in, the device keeps a signed number of the institution, so that its sign-in page shows the institution's name and fills in its code. It holds no name, no user and no password, and it is useless on another portal or when changed.
- **Uploads:** checked by content, renamed, stored privately and opened only through `download.php`. Hidden content, places and comments are removed from pictures.
- **Audit log:** cannot be edited. Tenant events are visible only to that tenant.

## 7. Repeated code

Each page is complete and loads no other PHP file. Code that repeats between pages sits between `KUDIX:BLOCK` markers. To change it, edit the original in `tools\blocks\`, then run:

```
W:\xamp\php\php.exe tools\sync_blocks.php --write
```

Without `--write`, the tool only reports copies that differ. Run it that way before every release.

## 8. Rerun the security test

Create a database named `kudix_web_test`, import `database.sql` into it, then run:

```
W:\xamp\php\php.exe -d extension=gd tests\auth_test.php
```

It needs a fresh test database each time and refuses any name that does not end in `_test`.

## 9. Email for sign-in and password links

KUDIX's own mail server sends password links and the emails to institutions. The easy way is the platform console: **Support**, **Emails to institutions**, enter the details and choose **Save and test**. The password is stored encrypted and never shown again.

Or add this to `kudix.json` in the private folder, with the details from your mail provider. If both are there, the file counts:

```json
"mail": {
  "host": "smtp.example.com",
  "port": 587,
  "security": "tls",
  "username": "no-reply@example.com",
  "password": "from-your-mail-provider",
  "from": "no-reply@example.com",
  "from_name": "KUDIX Micro Banking"
}
```

Use port 587 with `tls`, or 465 with `ssl`. Then ask for a password link on a test account. If nothing arrives, the reason is in `logs\`. Messages from an institution to its customers use that institution's own connection, set under **Administration**, **Connections**.

Two more settings in `kudix.json` are optional:

| Setting | Use |
|---|---|
| `"platform_addresses": ["203.0.113.7"]` | The platform console answers only visitors from these internet addresses. Everyone else sees "Page not found" |
| `"trusted_proxies": ["10.0.0.5"]` | Only if a proxy stands in front of the web server: the visitor address and HTTPS that this proxy reports are believed. Without it such headers are ignored |

The key of the AI service for general questions is entered in the platform console under **Assistant**, not in this file. It is stored encrypted with `app_key` and never shown again ([OPERATIONS_GUIDE.md](OPERATIONS_GUIDE.md) section 11). The server must be able to reach `api.anthropic.com` on port 443.

`"assistant_address"` and `"allow_local_providers": true` exist for the automatic tests only. Production ignores them.

## 10. Before production

- Set the environment to `production` and use HTTPS; plain HTTP is refused.
- Enter the mail server (section 9). Without it, production cannot send password links, and administrators must issue them.
- Set up backups and practise a restore ([BACKUP_AND_RECOVERY.md](BACKUP_AND_RECOVERY.md)).
- Fill in names, numbers and retention periods in [INCIDENTS_AND_RETENTION.md](INCIDENTS_AND_RETENTION.md).
- Schedule all jobs ([OPERATIONS_GUIDE.md](OPERATIONS_GUIDE.md) section 2).
- Hidden folders answer 404 (rule in `.htaccess`). Check it after every move to another server: `/kudix/.git/config` must not open. Better still, do not copy the `.git` folder to the server at all.
- Give the MySQL `root` account a password, and let MySQL listen on this computer only (`bind-address=127.0.0.1` in `my.ini`). XAMPP ships without either.
- Set `ServerTokens Prod` and `ServerSignature Off` in Apache, and allow only the Apache account and administrators into the private folder.
- Look at **System health** in the platform console. It names what is still open.
- Have someone from outside test the security. The tests in `tests\` do not replace that.
- Remove `tests\` and `tools\` from the server, or confirm the web server blocks them. On servers other than Apache, `.htaccess` files have no effect.

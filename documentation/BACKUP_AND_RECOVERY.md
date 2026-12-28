# Backup and Recovery

For the person who looks after the KUDIX server. Read it once now, and practise section 5 before the first real customer is entered.

## 1. What must be saved

| What | How | Without it |
|---|---|---|
| Database | `tools\backup.php` | Everything is lost |
| Uploaded files (ID documents, photos, logos) | The same tool, in the same backup | Evidence of who customers are is lost |
| `kudix_private\backup.key` | Copied by hand, once | **No backup can be opened** |
| `kudix_private\kudix.json` | Copied by hand, once, and again after each change | Saved provider passwords and two-factor sign-ins stop working |
| Program files | Keep a copy of each released version | Can be installed again |

Backups are encrypted. Keep the two key files **somewhere other than the backups**, for example on a USB stick in a safe and in a password manager. Someone who holds both a backup and its key can read every record.

## 2. Set up once

1. As `root`, make a database account that can only read:

   ```sql
   CREATE USER 'kudix_backup'@'localhost' IDENTIFIED BY 'another-strong-password';
   GRANT SELECT, SHOW VIEW, TRIGGER ON kudix.* TO 'kudix_backup'@'localhost';
   ```

   If `kudix.json` names the server as `127.0.0.1`, make the same account for `'kudix_backup'@'127.0.0.1'` too.
2. Create `W:\xamp\kudix_private\backup.cnf`:

   ```ini
   [client]
   user=kudix_backup
   password="another-strong-password"
   ```
3. Make the key: `W:\xamp\php\php.exe W:\xamp\htdocs\kudix\tools\backup.php --new-key`. Copy it and `kudix.json` to safe places.
4. Make a first backup by hand:

   ```
   W:\xamp\php\php.exe W:\xamp\htdocs\kudix\tools\backup.php --to=D:\kudix_backups --keep=30
   ```

   Use another disk than the one KUDIX runs on. A folder that the web server could show is refused.

## 3. Every day

Schedule it for the night, after the day close and before the daily jobs. On Windows, in a Command Prompt opened as administrator:

```
schtasks /Create /TN "KUDIX backup" /SC DAILY /ST 23:30 /TR "W:\xamp\php\php.exe W:\xamp\htdocs\kudix\tools\backup.php --to=D:\kudix_backups --keep=30"
```

On Linux: `30 23 * * * php /var/www/kudix/tools/backup.php --to=/backup/kudix --keep=30`

- KUDIX keeps working while the backup is made.
- `--keep=30` removes KUDIX backups older than 30 days. The newest three always stay.
- **Copy each new folder to another building or a cloud store as well.** The tool does not do that. A fire or theft would otherwise take the server and its backups together.
- Keep one backup of each month end for as long as your retention rules require (`INCIDENTS_AND_RETENTION.md`).
- Each morning, check that last night's folder is there. A backup that fails leaves no finished folder, prints the reason and ends with exit code 1.

## 4. Every week

```
W:\xamp\php\php.exe W:\xamp\htdocs\kudix\tools\restore.php --from=D:\kudix_backups\kudix-20260101-233000 --check
```

This opens the whole backup and proves it is complete and unchanged. It restores nothing.

## 5. Practise a restore: before you start, then every three months

This never touches the running system.

```
W:\xamp\php\php.exe W:\xamp\htdocs\kudix\tools\restore.php --from=D:\kudix_backups\kudix-20260101-233000 --database=kudix_practice --admin-user=root --files-to=W:\xamp\kudix_practice
```

The tool refuses a database that holds tables and a folder that holds files. At the end it checks the tables, the protection of posted records, row counts and uploaded files, and that savings, loans and cash agree with the ledger. Every line must say **OK**.

Write down the date, the backup used, how long it took and who did it. Then remove the practice database and folder; they hold real customer records.

## 6. Recover for real

1. **Stop the public site**: stop Apache, and pause the scheduled KUDIX jobs. Nobody should post while you recover.
2. **Keep the damaged system.** Do not repair or overwrite it. Copy its database folder and `kudix_private\logs` if you can.
3. On a new computer, install PHP, MySQL and the **same KUDIX version** as the backup. Put `kudix.json` and `backup.key` back into the private folder.
4. Check the newest backup (section 4), then restore it into a new database, for example `kudix_live2`, and a new folder.
5. Give the application's account its rights on the new database, as in `INSTALL_DATABASE.md` section 3. Give the backup account its rights too (section 2).
6. Move the restored `uploads` folder into `kudix_private`. Keep the old one under another name.
7. In `kudix.json`, change the database `name` to the new one. Change nothing else, above all not the encryption key.
8. Start Apache for yourself only. Sign in, and compare the newest transactions, the trial balance and **Reconciliations** with paper or messages from that day.
9. **Enter again what happened after the backup**, from receipts, collection sheets and provider statements. Under **Payments**, compare with the provider's file (**Compare with provider**). Money the provider received after the backup shows up there and nowhere else.
10. Everyone signs in again. Tell staff which receipts must be entered again, then open the system and restart the jobs.

Receipt numbers used after the backup will be given out a second time. Write the old number in the description when you enter a transaction again.

## 7. How much can be lost, and for how long

| | With this setup |
|---|---|
| Work lost at most | Everything since the last backup: up to one day |
| Time to restore | Measured in your own practice (section 5) |

If a day's work is too much to lose, make more backups during the day, or ask your database administrator to keep **binary logs** on another disk. These let the database be brought forward to a chosen minute. KUDIX does not set that up. The owner decides which loss is acceptable and writes it down.

## 8. Which event needs what

| Event | What to do |
|---|---|
| A wrong transaction | Reverse it in KUDIX. Never restore for this |
| Server disk fails, theft, fire | Section 6 on another computer |
| Database damaged, or records missing | Section 6. Keep the damaged copy for examination |
| Ransomware or a break-in | First `INCIDENTS_AND_RETENTION.md`, then section 6 on a clean computer from a backup made **before** the break-in, with new passwords |
| `kudix.json` lost | Put the saved copy back. If there is none, provider passwords and two-factor sign-ins must be set up again |
| `backup.key` lost | Delete nothing. Make a new key at once, then a new backup. Older backups cannot be opened again |
| Power or internet fails | Record on paper. The sheets are in **Collection sheet** and on printed account lists |

# TUDO - Unintended privesc: unauth → admin via Broken Access Control

Unauthenticated path to the `admin` account in [`bmdyy/tudo`](https://github.com/bmdyy/tudo)
(found on commit `66148a1`), separate from the two unintended RCEs already listed in `solutions/`.

> **Status:** merged upstream in [bmdyy/tudo PR #12](https://github.com/bmdyy/tudo/pull/12) and
> credited in the [`solutions/README.md`](https://github.com/bmdyy/tudo/blob/main/solutions/README.md)
> "Unintended" section (*Authentication Bypass, Missing Access Control in import_user.php*), with the
> PoC shipped as `solutions/unintended/importUser.py`.

## Root cause

`admin/import_user.php` is missing the auth guard that `admin/update_motd.php` has:

```php
// update_motd.php  - protected
session_start();
if (!isset($_SESSION['isadmin'])) { header('location: /index.php'); die(); }

// import_user.php  - no session check at all -> reachable unauthenticated
$user = unserialize($_POST['userobj']);
pg_execute($db, "importuser_query", array($user->username, $user->password, $user->description));
// insert into users (username, password, description) values ($1,$2,$3)
```

With no `UNIQUE` on `users.username` and `login.php` granting admin from the username string, an
attacker inserts a second `admin` row with a password hash they choose, then logs in.

## Chain

1. **(unauth)** `POST /admin/import_user.php` a serialized `User` with `username="admin"`, `password=sha256(<chosen>)`.
2. `POST /login.php` as `admin` / `<chosen>` → session gets `isadmin`.
3. `GET /index.php` → admin dashboard. Done.

Bypasses the intended `auth → user1 → stored-XSS/cron` chain entirely.

## PoC

```console
$ python3 poc_unintended.py http://localhost:8000
```

See [`poc_unintended.py`](./poc_unintended.py) (serializes the object in pure Python, uses a random
password per run so it stays idempotent).

## Fix

Add the `session_start()` + `isset($_SESSION['isadmin'])` guard to `import_user.php` (and
`upload_image.php`); add `UNIQUE` on `users.username`; store a role flag instead of inferring admin
from the username.

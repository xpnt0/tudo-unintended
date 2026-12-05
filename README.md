# TUDO - unintended: unguarded `/admin/` endpoints (unauth privesc + pre-auth RCE)

Two unintended results of the same root cause in [`bmdyy/tudo`](https://github.com/bmdyy/tudo)
(found on commit `66148a1`): the `/admin/` endpoints `import_user.php` and `upload_image.php` ship
with no authentication guard, so an unauthenticated attacker can both escalate to `admin` and get
direct pre-auth RCE as `www-data`. Separate from the two `postgres` RCEs already listed in
`solutions/`, which go through the `forgotusername.php` SQLi.

- **Vector 1, privilege escalation:** inject a second `admin` row via `import_user.php`, then log in.
- **Vector 2, pre-auth RCE:** `.phar` upload via `upload_image.php`, or PHP object injection via `import_user.php`.

> **Status:** Vector 1 was merged upstream in [bmdyy/tudo PR #12](https://github.com/bmdyy/tudo/pull/12)
> and credited in the [`solutions/README.md`](https://github.com/bmdyy/tudo/blob/main/solutions/README.md)
> "Unintended" section (*Authentication Bypass, Missing Access Control in import_user.php*), PoC shipped
> as `solutions/unintended/importUser.py`. Vector 2 below is a follow-up on the same missing guard.

## Root cause (shared)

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

## Vector 1: privilege escalation to admin

1. **(unauth)** `POST /admin/import_user.php` a serialized `User` with `username="admin"`, `password=sha256(<chosen>)`.
2. `POST /login.php` as `admin` / `<chosen>` -> session gets `isadmin`.
3. `GET /index.php` -> admin dashboard. Done.

Bypasses the intended `auth -> user1 -> stored-XSS/cron` chain entirely.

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

## Vector 2: pre-auth RCE as www-data

The same missing guard is more than a BAC-to-admin bug. Both reachable `/admin/` endpoints
double as the entry points of the two unintended RCEs already shipped in `solutions/rce`
(`imageUpload.py`, `deserialize.py`), yet neither needs a session. So the RCE is pre-auth, not
a post-admin step. Verified against upstream (`bmdyy/tudo`) in Docker, no cookie sent, twice per
route, each returning `uid=33(www-data)`.

### Route 1 - `upload_image.php` (.phar upload)

`upload_image.php` has no `session_start()` / `isadmin` check at all. An unauthenticated
`POST` of a file with a GIF header (to pass `getimagesize`), `image/gif` mime, and a `.phar`
extension (not in the extension blocklist) lands in `../images/`, and PHP executes it on `GET`:

```php
// upload_image.php - no session check anywhere in the file
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if ($_FILES['image']) {
        // getimagesize + extension blocklist + mime allowlist ... then:
        move_uploaded_file($_FILES['image']['tmp_name'], '../images/'.$path);
```

1. **(unauth)** `POST /admin/upload_image.php` a GIF-magic `.phar` webshell.
2. `GET /images/<random>.phar?cmd=id` -> `www-data`.

Side effect: a row is added to `motd_images (path, title)` per upload.

### Route 2 - `import_user.php` (PHP object injection)

The same unguarded `import_user.php` calls `unserialize($_POST['userobj'])`. `utils.php`
defines a `Log` class whose `__destruct` does `file_put_contents($this->f, $this->m, FILE_APPEND)`,
so an injected `Log` object writes attacker content to an attacker-chosen path:

```php
// import_user.php - no session check; unserialize of user input
$user = unserialize($_POST['userobj']);
$ret = pg_execute($db, "importuser_query", array($user->username, $user->password, $user->description));
```

1. **(unauth)** `POST /admin/import_user.php` a serialized `Log` with `f=/var/www/html/<random>.php`
   and `m=<?php ... shell_exec($_GET['cmd']) ... ?>`.
2. `GET /<random>.php?cmd=id` -> `www-data`.

The `INSERT` fails harmlessly because `Log` has no `username`/`password`/`description` properties
(PHP logs `Undefined property: Log::$username ...`), but `__destruct` still fires and writes the
file. No row is added to `users`.

### Control

`admin/update_motd.php` *does* have the guard, so with no cookie it `302`s to `/index.php` and
writes nothing. That is the proof the other two endpoints are missing the check, not that the
whole `/admin/` directory is unauthenticated by design.

### PoC

```console
$ python3 preauth_rce.py http://localhost:8000
[*] phar: uploaded 3b04ba7d04f4.phar (no cookie sent)
[+] phar: RCE confirmed -> uid=33(www-data) gid=33(www-data) groups=33(www-data)
[*] deserialize: wrote 3695747fe9ad.php via Log::__destruct (no cookie sent)
[+] deserialize: RCE confirmed -> uid=33(www-data) gid=33(www-data) groups=33(www-data)
```

See [`preauth_rce.py`](./preauth_rce.py). Pure Python (stdlib + `requests`): it builds the `.phar`
bytes and serializes the `Log` object itself, no `php`/`node` binary needed. `--route {phar,deserialize,both}`
selects a route (default `both`), random filenames per run, and `--shell LHOST:LPORT` swaps the
benign `id` for a bash reverse shell.

### Fix

Same as above: add the `isadmin` guard to `upload_image.php` and `import_user.php`. For route 1,
decide file names/extensions server-side instead of trusting the client, and serve `/images/` as
static files only. For route 2, do not `unserialize` user input (use JSON or an allowlisted format).

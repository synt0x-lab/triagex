# Operating TriageX

This guide covers installing, backing up and upgrading TriageX, and what its features need
from the people who run it. Every setting is described in
[triagex.example.yaml](../../triagex.example.yaml). The threats that the security measures
answer are in the [threat model](../security/THREAT_MODEL.md).

## Installation

An installation needs, in this order: a verified release, MySQL 8.4 with two accounts, two
key rings, the database schema, the server, the first administrator, and a reverse proxy
with TLS. The Compose file of the release does the middle part.

### With Docker Compose

You need Docker with Compose 2.24 or newer. The file
[docker-compose.release.yml](../../deploy/compose/docker-compose.release.yml) runs the
released image and MySQL. It has no default passwords and listens on 127.0.0.1 only.

1. **Choose a version** and [verify the image](verifying-releases.md).
2. **Get the Compose file** of that version into a directory of its own:

   ```sh
   mkdir -m 0700 triagex && cd triagex
   curl -fLO https://raw.githubusercontent.com/synt0x-lab/triagex/v0.1.0/deploy/compose/docker-compose.release.yml
   ```

3. **Write the settings** into a file `.env` next to it. The last line lets you leave out
   `-f docker-compose.release.yml` in every command below:

   ```sh
   (umask 077; cat > .env <<EOF
   TRIAGEX_VERSION=0.1.0
   TRIAGEX_DB_PASSWORD=$(openssl rand -hex 24)
   TRIAGEX_DB_MIGRATE_PASSWORD=$(openssl rand -hex 24)
   TRIAGEX_PUBLIC_URL=https://triagex.example.com
   COMPOSE_FILE=docker-compose.release.yml
   EOF
   )
   ```

   To run exactly the image you verified, add its digest to the version:
   `TRIAGEX_VERSION=0.1.0@sha256:…`. MySQL takes over the two passwords when it starts for the
   first time; changing them here later does not change them in the database.
4. **Start it.** The first start creates the database accounts and both key rings, and
   applies the schema:

   ```sh
   docker compose up -d --wait
   ```

5. **Create the first administrator.** The first command asks for a password:

   ```sh
   docker compose exec -it triagex triagex user create --username admin --display-name "Administrator"
   docker compose exec triagex triagex role grant --username admin --role instance_admin
   ```

   `instance_admin` manages users and settings, but cannot see findings. Somebody needs the
   role `security_lead` too, to create products and to triage: grant it the same way, or
   later in the web UI. Keep a second instance administrator, in case one loses their
   password or their second factor.
6. **Set up the [reverse proxy](#reverse-proxy-with-tls)**, then log in at your address. The
   default setting asks administrators and security roles for a second factor, so have an
   authenticator app ready.
7. **Set up the backup**, and try the restore once
   ([Backup and restore](#backup-and-restore)).

Other settings go into the optional file `triagex.env` next to the Compose file (mode 0600),
under the names of `triagex.example.yaml` as environment variables. Run
`docker compose up -d --wait` after a change:

```sh
TRIAGEX_SERVER__TRUSTED_PROXIES=172.18.0.1
TRIAGEX_EMAIL__SMTP__HOST=smtp.example.com
TRIAGEX_EMAIL__SMTP__FROM=TriageX <triagex@example.com>
```

MySQL gets 128 MiB of buffer pool, which is enough to start. For large installations set
`TRIAGEX_DB_BUFFER_POOL` in `.env`, for example to `4G`. If the port 8080 is in use, set
`TRIAGEX_HTTP_PORT`.

### Without Compose

This is the way with the server archive, on a Linux host with systemd. MySQL 8.4 runs on another
host, here `db.example.com`. If it runs on the same host, write `localhost` instead and skip
step 5. Run the commands as root. `runuser -u triagex --` runs one as the user of the server.

1. **Install the program.** [Verify the archive](verifying-releases.md), then:

   ```sh
   tar -xzf triagex_0.1.0_linux_amd64.tar.gz
   cd triagex_0.1.0_linux_amd64
   install -m 0755 triagex /usr/local/bin/triagex
   ```

2. **Create the user and the directories.** `/etc/triagex` holds the configuration, which the
   server can read but not change. Only the server's user can open the directories for the key
   rings and for the uploaded files:

   ```sh
   useradd --system --user-group --home-dir /var/lib/triagex --shell /usr/sbin/nologin triagex
   install -d -m 0750 -o root -g triagex /etc/triagex
   install -d -m 0700 -o triagex -g triagex /etc/triagex/keys /var/lib/triagex
   ```

3. **Create two database passwords.** Only root can read the second one: the server does not
   need it.

   ```sh
   (umask 077
   openssl rand -hex 24 > /etc/triagex/db_password
   openssl rand -hex 24 > /etc/triagex/db_migrate_password)
   chown root:triagex /etc/triagex/db_password
   chmod 0640 /etc/triagex/db_password
   ```

4. **Prepare MySQL.** Run this as the MySQL administrator, with the two passwords in place of
   the dots ([Database accounts](#database-accounts) explains the accounts and the setting):

   ```sql
   CREATE DATABASE triagex CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
   CREATE USER 'triagex_migrate'@'%' IDENTIFIED BY '... db_migrate_password ...';
   GRANT ALL PRIVILEGES ON triagex.* TO 'triagex_migrate'@'%';
   CREATE USER 'triagex'@'%' IDENTIFIED BY '... db_password ...';
   GRANT SELECT, INSERT, UPDATE, DELETE ON triagex.* TO 'triagex'@'%';
   SET PERSIST log_bin_trust_function_creators = ON;
   ```

5. **Give MySQL a certificate** that TriageX can check
   ([TLS to the database](#tls-to-the-database)).
6. **Create both key rings** as the server's user:

   ```sh
   runuser -u triagex -- triagex audit keygen --file /etc/triagex/keys/audit.keys
   runuser -u triagex -- triagex secrets keygen --file /etc/triagex/keys/secrets.keys
   ```

7. **Write the configuration.** The archive holds the `triagex.example.yaml` of its version:

   ```sh
   install -m 0640 -o root -g triagex triagex.example.yaml /etc/triagex/triagex.yaml
   ```

   Change these settings in `/etc/triagex/triagex.yaml` and keep the others:

   ```yaml
   server:
     addr: "127.0.0.1:8080"
     trusted_proxies: ["127.0.0.1"]
     public_url: https://triagex.example.com
   database:
     host: db.example.com
     password_file: /etc/triagex/db_password
     tls: true
   storage:
     path: /var/lib/triagex
   audit:
     keys_file: /etc/triagex/keys/audit.keys
   secrets:
     keys_file: /etc/triagex/keys/secrets.keys
   ```

   The server speaks plain HTTP. With `127.0.0.1` in `addr`, only the reverse proxy on the same
   host reaches it. The `:8080` of the example would open it to the network, without TLS. If the
   proxy runs on another host, use the address of an internal network, let only the proxy reach
   the port, and put the proxy's address into `trusted_proxies`. With MySQL on the same host,
   leave `database.tls` at `preferred`.
8. **Create the tables**, with the migration account:

   ```sh
   TRIAGEX_DATABASE__MIGRATE_USER=triagex_migrate \
   TRIAGEX_DATABASE__MIGRATE_PASSWORD_FILE=/etc/triagex/db_migrate_password \
   triagex migrate up --config /etc/triagex/triagex.yaml
   ```

9. **Start the server with systemd.** Write this into `/etc/systemd/system/triagex.service`:

   ```ini
   [Unit]
   Description=TriageX
   Wants=network-online.target
   After=network-online.target

   [Service]
   User=triagex
   Group=triagex
   ExecStart=/usr/local/bin/triagex serve --config /etc/triagex/triagex.yaml
   Restart=on-failure
   RestartSec=5
   TimeoutStopSec=30
   UMask=0077
   NoNewPrivileges=yes
   CapabilityBoundingSet=
   ProtectSystem=strict
   ReadWritePaths=/var/lib/triagex
   ProtectHome=yes
   PrivateTmp=yes
   PrivateDevices=yes

   [Install]
   WantedBy=multi-user.target
   ```

   The server can then write only to `/var/lib/triagex` and to a `/tmp` of its own. Start it, and
   look at the answer (`ok`) and the log:

   ```sh
   systemctl daemon-reload
   systemctl enable --now triagex
   curl --retry 10 --retry-delay 1 --retry-connrefused http://127.0.0.1:8080/readyz
   journalctl -u triagex
   ```

   If the server cannot reach MySQL when it starts, it ends, and systemd starts it again after 5
   seconds.
10. **Create the first administrator.** The first command asks for a password:

    ```sh
    runuser -u triagex -- triagex user create --config /etc/triagex/triagex.yaml --username admin --display-name "Administrator"
    runuser -u triagex -- triagex role grant --config /etc/triagex/triagex.yaml --username admin --role instance_admin
    ```

    Somebody needs the role `security_lead` too; grant it the same way. Step 5 of
    [the installation with Compose](#with-docker-compose) says what the roles are for.
11. **Set up the [reverse proxy](#reverse-proxy-with-tls)**, then log in at your address with an
    authenticator app ready.
12. **Set up the backup**, and try the restore once
    ([Backup and restore](#backup-and-restore)).

The rest of this guide writes commands in a short form, such as `triagex audit verify`. Add the
user and the configuration here; with Compose, run the command in the container:

```sh
runuser -u triagex -- triagex audit verify --config /etc/triagex/triagex.yaml
docker compose exec triagex triagex audit verify
```

### Reverse proxy with TLS

TriageX speaks plain HTTP; TLS is the job of a reverse proxy. The session cookie is sent
over HTTPS only, so nobody can log in at `http://triagex.example.com`. An example for nginx
on the same host:

```nginx
server {
    listen 443 ssl;
    server_name triagex.example.com;
    ssl_certificate     /etc/nginx/triagex/cert.pem;
    ssl_certificate_key /etc/nginx/triagex/key.pem;
    add_header Strict-Transport-Security "max-age=31536000" always;

    client_max_body_size 260m;      # a little more than import.max_upload_size
    proxy_request_buffering off;    # stream uploads instead of storing them first
    proxy_read_timeout 10m;         # import.upload_timeout
    proxy_send_timeout 10m;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}

# Refuse every other host name.
server {
    listen 443 ssl default_server;
    ssl_reject_handshake on;
    return 421;
}
```

- **HSTS.** With the `Strict-Transport-Security` header, browsers refuse plain HTTP for this host
  name for the given time (here one year), whatever runs there. Start with a short time, such
  as `max-age=300`, until TLS works.
- **Host.** Pass the original `Host` on. TriageX compares it with the browser's `Origin` and
  refuses requests of other sites.
- **Other host names.** The second `server` block refuses requests for any other name. Without it,
  nginx passes them to TriageX too. Leave it out if another site on the same nginx is already the
  `default_server`: such requests then go there. The block needs nginx 1.19.4 or newer.
- **Client addresses.** Set `server.trusted_proxies` to the address the proxy connects from.
  Otherwise the audit log shows the proxy's address, and the limit of failed logins counts
  all people together. With the Compose file and a proxy on the same host, this is the
  gateway of the stack's network. Look again after `docker compose down`, which removes the
  network:

  ```sh
  docker network inspect triagex-release_default --format '{{(index .IPAM.Config 0).Gateway}}'
  ```

- **Public address.** `server.public_url` (`TRIAGEX_PUBLIC_URL` in the Compose file) is the
  address in the browser. Links in e-mails and Jira issues, and single sign-on, use it.
- **Health.** `/healthz` answers while the process runs, `/readyz` when it reaches the
  database too.

### Disk encryption

TriageX stores reports, attachments and the content of the database unencrypted. Only the keys
of second factors, Jira tokens and single sign-on tokens are encrypted; passwords and API tokens
are hashed. Put the volumes of the server and of MySQL on an encrypted disk.

### Outbound connections

TriageX needs no connection to the internet until you switch on a feature that does. MySQL never
needs one. If you limit outbound connections at the firewall, allow DNS and these from the
server:

| Feature | Destination |
|---|---|
| E-mail | your mail server, on `email.smtp.port` |
| Single sign-on | your identity provider, HTTPS |
| Jira | the address of each connection, HTTPS |
| Daily download of KEV and EPSS | `www.cisa.gov` and `epss.empiricalsecurity.com`, HTTPS |
| `auth.breached_password_api` | `api.pwnedpasswords.com`, HTTPS |

With Docker on Linux, rules for containers belong into the `DOCKER-USER` chain: their traffic
does not pass the host's own `INPUT` and `OUTPUT` rules.

## Backup and restore

Four things belong to a backup. Without one of them, a restore is not complete:

| What | Where | Without it |
|---|---|---|
| Database | MySQL schema `triagex` | nothing is left |
| Uploaded files (reports, attachments) | `storage.path`; volume `triagex-data` | findings stay, their reports and attachments are gone |
| Audit key ring | `audit.keys_file`; volume `triagex-audit` | the audit log cannot be verified |
| Secrets key ring | `secrets.keys_file`; volume `triagex-secrets` | people with a second factor cannot log in, Jira tokens must be entered again |

Keep a copy of `.env` and `triagex.env` too, or of your configuration file.

**Keep the key rings apart from the database backup.** Whoever has the database and the
audit keys can forge the audit log; with the secrets keys they can copy the second factors.
The key rings change only when you add a key, so one copy after the installation and after
each rotation is enough.

### Backup

Back up the database first and the files after it. Every file that the database names is
then in the backup, apart from those that TriageX deletes in between because their retention
is over. The head of the audit log comes before both: the backup then contains it for sure,
and the restore can check it. The server can keep running.

With the Compose file, as a script that runs every day:

```sh
#!/usr/bin/env bash
set -euo pipefail
umask 077
cd /srv/triagex    # the directory of the Compose file
backup=/backup/triagex/$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "$backup"
verified=0
docker compose exec -T triagex triagex audit verify > "$backup/audit-head.txt" || verified=$?
docker compose exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_PASSWORD" exec mysqldump \
  --user=triagex_migrate --single-transaction --no-tablespaces --set-gtid-purged=OFF triagex' |
  gzip > "$backup/database.sql.gz"
docker compose cp triagex:/var/lib/triagex/. - | gzip > "$backup/files.tar.gz"
exit "$verified"
```

If the audit log is not intact, the script still makes the backup and then ends with an error.
Let a person look at `audit-head.txt` in that case ([Verifying](#verifying)).

The key rings, to another place:

```sh
umask 077
keys=/safe/triagex-keys
mkdir -p "$keys"
docker compose cp triagex:/var/lib/triagex-audit/. - > "$keys/audit-keys.tar"
docker compose cp triagex:/var/lib/triagex-secrets/. - > "$keys/secrets-keys.tar"
```

Without Compose, run this script as root on the host of the server. It needs the client programs
of MySQL 8.4 there: `mysqldump`, and `mysql` for the restore. The dump uses the migration
account, because the application account does not see the triggers, so its dump would lack them:

```sh
#!/usr/bin/env bash
set -euo pipefail
umask 077
backup=/backup/triagex/$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "$backup"
verified=0
runuser -u triagex -- triagex audit verify --config /etc/triagex/triagex.yaml \
  > "$backup/audit-head.txt" || verified=$?
MYSQL_PWD=$(cat /etc/triagex/db_migrate_password) mysqldump \
  --host=db.example.com --user=triagex_migrate \
  --ssl-mode=VERIFY_IDENTITY --ssl-ca=/etc/ssl/certs/ca-certificates.crt \
  --single-transaction --no-tablespaces --set-gtid-purged=OFF triagex |
  gzip > "$backup/database.sql.gz"
# tar ends with 1 when a file disappears while it reads; every other error stops the script.
{ tar -C /var/lib/triagex --exclude='*.tmp-*' -cf - . || [ $? -eq 1 ]; } | gzip > "$backup/files.tar.gz"
exit "$verified"
```

`--ssl-ca` names the certificate authorities of the system; this is the path on Debian and
Ubuntu. With MySQL on the same host, use `--host=localhost` and leave out the line with
`--ssl-mode`. The key rings, to another place:

```sh
install -d -m 0700 /safe/triagex-keys
install -m 0600 /etc/triagex/keys/audit.keys /etc/triagex/keys/secrets.keys /safe/triagex-keys/
```

The backups contain reports, which can hold secrets, and the password hashes. Encrypt them,
and limit who can read them. A file that TriageX deleted stays in older backups until you
delete those.

### Restore

Restore into an empty installation of the **same version**, and upgrade afterwards if you
want to.

With the Compose file: put it into a new directory with `.env` and `triagex.env`.
The database passwords may be new ones. Then run this script there:

```sh
#!/usr/bin/env bash
set -euo pipefail
backup=/backup/triagex/20270115T020000Z
keys=/safe/triagex-keys
docker compose up --no-start    # creates the volumes, starts nothing
docker compose cp - triagex-keys:/var/lib/triagex-audit < "$keys/audit-keys.tar"
docker compose cp - triagex-secrets-keys:/var/lib/triagex-secrets < "$keys/secrets-keys.tar"
gunzip -c "$backup/files.tar.gz" | docker compose cp - triagex:/var/lib/triagex
docker compose up -d --wait mysql
gunzip -c "$backup/database.sql.gz" | docker compose exec -T mysql sh -c \
  'MYSQL_PWD="$MYSQL_PASSWORD" exec mysql --user=triagex_migrate triagex'
docker compose up -d --wait
```

Then check it:

```sh
docker compose exec triagex triagex audit verify --anchor <the head in audit-head.txt>
docker compose exec triagex triagex findings verify
```

Without Compose: on the new host and an empty MySQL, follow
[the installation](#without-compose) from step 1 to 5. Leave out the key rings (step 6) and the
tables (step 8), because both come from the backup. Put your saved configuration file into
`/etc/triagex` (step 7), and write the unit file of step 9 without starting the server. The
database passwords may be new ones. Then run this script as root:

```sh
#!/usr/bin/env bash
set -euo pipefail
backup=/backup/triagex/20270115T020000Z
keys=/safe/triagex-keys
install -m 0600 -o triagex -g triagex "$keys/audit.keys" "$keys/secrets.keys" /etc/triagex/keys/
gunzip -c "$backup/files.tar.gz" | tar -C /var/lib/triagex -xpf -
chown -R triagex:triagex /var/lib/triagex
gunzip -c "$backup/database.sql.gz" |
  MYSQL_PWD=$(cat /etc/triagex/db_migrate_password) mysql \
    --host=db.example.com --user=triagex_migrate \
    --ssl-mode=VERIFY_IDENTITY --ssl-ca=/etc/ssl/certs/ca-certificates.crt triagex
systemctl daemon-reload
systemctl enable --now triagex
```

Then check it:

```sh
runuser -u triagex -- triagex audit verify --config /etc/triagex/triagex.yaml --anchor <the head in audit-head.txt>
runuser -u triagex -- triagex findings verify --config /etc/triagex/triagex.yaml
```

In both cases, the first check proves that the audit log is complete up to the backup and that
the key ring fits. Then log in with a second factor, and download the report of a scan.

Try a restore before you need it, on another host or under another project name
(`COMPOSE_PROJECT_NAME` in `.env`, with another port).

## Upgrading

Read the [changelog](../../CHANGELOG.md) first, then make a backup. There is no way back to an
older version on a migrated database: to go back, restore the backup.

With the Compose file, set the new version in `.env`, compare the Compose file of the new
version with yours, and run:

```sh
docker compose pull
docker compose up -d --wait
```

The one-shot `triagex-migrate` service migrates the database, and the server starts only
after it has finished.

Without Compose, verify and unpack the archive of the new version, and compare its
`triagex.example.yaml` with your configuration. Then run as root, with the new version in the
second line:

```sh
systemctl stop triagex
install -m 0755 triagex_0.2.0_linux_amd64/triagex /usr/local/bin/triagex
TRIAGEX_DATABASE__MIGRATE_USER=triagex_migrate \
TRIAGEX_DATABASE__MIGRATE_PASSWORD_FILE=/etc/triagex/db_migrate_password \
triagex migrate up --config /etc/triagex/triagex.yaml
systemctl start triagex
```

This keeps the migration credentials out of the running server. Alternatively,
`database.auto_migrate: true` applies the migrations at startup. It then needs the
migration account too, opens one connection with it and closes it before serving.

## Release artifacts and license

Run a released image (`ghcr.io/synt0x-lab/triagex:<version>`, pinned by digest) or the
server archive of a release, and verify it first
([verifying releases](verifying-releases.md)). The license texts are in
`/usr/share/doc/triagex/` in the image and next to the binary in the archive. The server
archive also holds the `triagex.example.yaml` of its version.

TriageX is licensed under the AGPL-3.0-only. If you run a **modified**
version, section 13 of the license requires you to offer the users of your instance
the corresponding source code of that version, for example with a link on your intranet
page or login notice. Running an unmodified release creates no such obligation beyond
what the upstream repository already provides. Configuration, your data and reverse
proxies in front of TriageX are not modifications.

## Database accounts

TriageX uses two MySQL accounts.

| Account | Setting | Privileges | Used by |
|---|---|---|---|
| Application | `database.user` | `SELECT, INSERT, UPDATE, DELETE` on the schema | `triagex serve` and the administrative commands |
| Migration | `database.migrate_user` | all privileges on the schema, nothing global | `triagex migrate up`, `database.auto_migrate` |

The application account cannot change the schema or drop the triggers that keep the
audit log and the finding history append-only. A stolen application password or an SQL
injection can therefore not rewrite history.

```sql
CREATE USER 'triagex_migrate'@'%' IDENTIFIED BY '...';
GRANT ALL PRIVILEGES ON triagex.* TO 'triagex_migrate'@'%';

CREATE USER 'triagex'@'%' IDENTIFIED BY '...';
GRANT SELECT, INSERT, UPDATE, DELETE ON triagex.* TO 'triagex'@'%';
```

At startup the server reads its own grants (`SHOW GRANTS`). If the application account
has more than the four privileges above, the server logs an error naming the extra
grants. It still starts, so that the grants can be corrected without downtime.

### Triggers and the binary log

The migrations create triggers. With the binary log on (the MySQL 8.4 default), MySQL
lets an account without `SUPER` create triggers only when
`log_bin_trust_function_creators` is `ON`. Otherwise the migration fails with error
1419, and its message names this setting.

- **Self-managed MySQL:** start the server with `--log-bin-trust-function-creators=ON`,
  or set it once with `SET PERSIST log_bin_trust_function_creators = ON` as root. The
  Compose files set it.
- **Managed databases** (Amazon RDS and Aurora, Azure Database for MySQL, Google Cloud
  SQL): set `log_bin_trust_function_creators = 1` in the instance's parameter group or
  server parameters. `SUPER` is not available there.

The setting lets accounts that create triggers or stored functions skip a check for
statements that are unsafe to replicate. The triggers of TriageX only compare columns
and signal errors.

### TLS to the database

If MySQL runs on another host, set `database.tls` to `true`.

| `database.tls` | Encrypted | Certificate checked |
|---|---|---|
| `true` | always | yes |
| `preferred` (default) | if MySQL offers it | no |
| `skip-verify` | always | no |
| `false` | no | no |

Without the check, somebody in the network between the two hosts can pretend to be MySQL and read
everything. Use `preferred` only for MySQL on the same host or in the network of the Compose
stack.

`true` needs a certificate that names the host exactly as `database.host` does, as a subject
alternative name, and that comes from a certificate authority (CA) that the server's system
trusts. **The certificate that MySQL makes for itself does not work**, because it names no host.
TriageX then stops with `certificate is not valid for any names`. Replace it with one from the
CA of your company, or from a small CA of your own. For the second way, run this in a directory
that only you can read (OpenSSL 3):

```sh
umask 077
openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -subj "/CN=TriageX database CA" \
  -keyout ca-key.pem -out ca.pem
openssl req -x509 -CA ca.pem -CAkey ca-key.pem -newkey rsa:3072 -nodes -days 730 \
  -subj "/CN=db.example.com" -addext "subjectAltName=DNS:db.example.com" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -keyout server-key.pem -out server-cert.pem
```

On the database host, put three of the files into MySQL's data directory, in place of those that
MySQL made, and let MySQL read them again:

```sh
install -m 0600 -o mysql -g mysql server-key.pem /var/lib/mysql/server-key.pem
install -m 0644 -o mysql -g mysql server-cert.pem /var/lib/mysql/server-cert.pem
install -m 0644 -o mysql -g mysql ca.pem /var/lib/mysql/ca.pem
mysql -u root -p -e 'ALTER INSTANCE RELOAD TLS'
```

On the host of TriageX, make the system trust the CA (Debian and Ubuntu):

```sh
install -m 0644 ca.pem /usr/local/share/ca-certificates/triagex-db.crt
update-ca-certificates
```

Keep `ca-key.pem` away from both hosts. Replace the server certificate before it expires, here
after two years, with the second `openssl` command.

## Audit key ring

Every audit event is sealed into a hash chain with an HMAC key:

```text
hash = HMAC-SHA256(key, "triagex/audit/v1" || previous hash || event)
```

Changing, deleting, reordering or inserting an event breaks the chain from there on.
Only someone with the keys can compute a consistent chain.

The keys are in a file named by `audit.keys_file`. It holds one `id:base64-key` per
line, each key at least 32 bytes. The last key seals new events; all keys verify old
ones. The server and every command that writes audit events refuse to start without
a usable key ring.

```sh
triagex audit keygen --file /etc/triagex/keys/audit.keys   # creates or appends k1, k2, ...
```

- **Permissions.** Readable by the server's user only (`keygen` creates it with mode
  `0600`). In containers, mount it read-only or supply it as a secret.
- **Separation.** Keep the key ring away from the database host and its backups. With
  the keys, database root can forge a consistent chain. Without them, they can only
  break it.
- **Backup.** Back the file up separately from the database. A lost key leaves the
  events it sealed unverifiable: `verify` reports them as sealed with an unknown key.
- **Rotation.** Run `keygen` again: it appends a key, and the server seals with it after
  a restart. Never remove old keys; they verify the events they sealed.

## Verifying

```sh
triagex audit verify [--anchor SEQ:HASH]
```

`verify` recomputes the seal of every event and the daily digests of the finding
history (see below). It reports each problem it finds:

- events that were changed, deleted, reordered or inserted, by sequence number;
- events sealed with a key that is not in the key ring;
- events without a seal;
- a stored chain head that does not match the chain;
- days of finding history that changed after their digest.

It only reads, so it is safe on a running instance. It needs the same database and
`audit.keys_file` settings as the server.

| Exit status | Meaning |
|---|---|
| 0 | intact; prints the number of events and the head as `SEQ:HASH` |
| 3 | tampered with; every problem is printed |
| 1 | the check could not run (configuration, connection, key ring) |

**Anchors.** Deleting the newest events and moving the stored head back leaves a
consistent, shorter chain. Only a position recorded earlier, outside the database,
shows it. Pass one as `--anchor SEQ:HASH`; the chain must still contain it unchanged.
Anchors come from:

- the head printed by an earlier `verify` run (keep it, for example in the monitoring
  system that runs `verify` daily);
- the forwarded log (next section): every event line carries its `seq` and `hash`.

## Forwarding to the log

With `audit.forward: log` (the default), the server writes every committed audit event
to its log at info level, with the message `audit event` and all fields, including
`seq` and `hash`. One instance forwards at a time (a database lock); another takes over when it stops. Events
written while no server ran (command-line administration) are forwarded at the next
start. After a crash an event may be logged twice, never skipped.

Ship the log to a system the database administrators cannot change (a SIEM or a log
service with retention). It is then an independent copy of the audit log, and the
anchor that `verify` needs to detect a truncated tail.

## Daily digest of the finding history

The finding history (`finding_events`) is append-only by trigger but not chained:
imports write thousands of events, and one chain would serialize every import. Instead,
the periodic job `audit.finding_events_digest` records an audit event
`finding_events.digest` for every UTC day. The event holds the first and last ID, the
count and the SHA-256 of the day's rows.

A day is digested from 02:00 UTC on the next day on. The job runs hourly on one
instance, so the digest of a day appears between 02:00 and 03:00 UTC. Days without
history get a digest too, so that rows inserted into them later are detected. `verify`
recomputes every recorded digest.

## Login protection

Besides the per-account lockout (`auth.login_max_failures`), failed logins and failed
current-password checks are counted per client address in the database, shared by all
instances. A client with more than `auth.client_max_failures` (20) failures within
`auth.client_window` (10 minutes) gets `429 Too Many Requests` with `Retry-After` until
its window ends, whatever username it tries. IPv6 clients are counted per /64.

- Behind a reverse proxy, set `server.trusted_proxies`. Otherwise every client has the
  proxy's address and one attacker throttles everybody.
- Many users behind one NAT share a counter. Raise `auth.client_max_failures` if an
  office gets throttled by ordinary typos; the audit event `auth.client_throttled`
  names the address.
- A rate limit at the reverse proxy is still recommended against floods: the limiter
  only counts failures.
- The hourly job `auth.login_throttle_cleanup` deletes counters of passed windows.

Spraying from many addresses is not slowed down, but reported: more than
`auth.spray_alert_failures` (100) failed logins against at least 20 usernames within ten
minutes write the audit event `auth.spray_suspected` and an error-level log line, at
most once per ten minutes. Alert on that log line. The `auth.login` failures in the
audit log name the client addresses.

New passwords are checked against an embedded list of common passwords. With
`auth.breached_password_api: true` they are also checked against the Have I Been Pwned
range API: only the first five hex characters of the password's SHA-1 are sent to
`api.pwnedpasswords.com`, which must be reachable through your egress rules. When the API
does not answer within two seconds, the password is accepted and a warning is logged.

## Two-factor authentication

People log in with a password and, once they have set one up, a code of an
authenticator app (TOTP) or one of ten single-use recovery codes. Who must
set up a factor is an instance setting, changed by an instance administrator on the
Users page or with the CLI:

```sh
triagex auth mfa-policy                      # shows the setting
triagex auth mfa-policy required_for_all     # optional | required_for_privileged | required_for_all
```

The default, `required_for_privileged`, covers the instance administrators and the
security lead, analyst and auditor roles in any scope. A user who must set up a factor,
or change a password an administrator set, can do nothing else until they did: every
other request answers 403 `mfa_enrollment_required` or `password_change_required`, and
the web UI shows the setup page. Service accounts are not affected; they use API tokens.

- **Lost device.** With a recovery code the user logs in and replaces the factor on the
  account page. Without one, an instance administrator resets it on the user's page
  (it deletes the factor and the recovery codes and ends the user's sessions). Check
  who you are talking to first: a reset hands the account to whoever knows the
  password.
- **The last administrator** resets their own factor on the host:
  `triagex user reset-mfa --username <name>`.
- **Issuer.** `auth.totp_issuer` (default `TriageX`) names the instance in the
  authenticator apps; set it when users have accounts on several instances.
- **Temporary passwords.** Passwords set by an administrator in the API or web UI must
  be changed at the next login. `triagex user create` and `user set-password` set a
  temporary password only with `--temporary`.

### Secrets key ring

The TOTP keys are stored encrypted with AES-256-GCM under a key ring named by
`secrets.keys_file`: one `id:base64-key` per line, exactly 32 bytes each. The last key
encrypts; all keys decrypt. The server refuses to start without a usable key ring.

```sh
triagex secrets keygen --file /etc/triagex/keys/secrets.keys   # creates or appends k1, k2, ...
```

- **Separate from the audit key ring and from the database backups.** With a database
  dump alone the factors cannot be cloned; with the dump and the key ring they can.
- **Backup.** Without the key ring nobody with a factor can log in. Their factors must
  then be reset (`triagex user reset-mfa`, or by an administrator who can still log
  in); no other data is lost.
- **Rotation.** Append a key with `keygen`, restart the server so that it encrypts with
  the new key, run `triagex secrets rotate` (re-encrypts every stored secret with the
  newest key, in batches), then remove the old key and restart again.

## Single sign-on

People can log in through an OpenID Connect identity provider (IdP) such as Keycloak,
Microsoft Entra ID, Okta, Google Workspace or Authentik. Only one IdP is
supported per instance. To set it up:

1. **Register a client at the IdP.** Use a confidential client (client secret) with
   the authorization code flow, and allow PKCE (S256) if the IdP asks.
   - Redirect URI: `<server.public_url>/api/v1/auth/oidc/callback`.
   - Post-logout redirect URI: `<server.public_url>/login`.
   - Put the person's groups into the ID token. Keycloak: a "Group Membership" mapper
     with the claim `groups` and without the full path. Entra ID: a groups claim, which
     carries group object IDs, so map the IDs. Okta: a groups claim with a filter.
2. **Configure TriageX** in `auth.oidc` (see `triagex.example.yaml`): the `issuer`,
   which every ID token must name exactly, the `client_id` and the secret in
   `client_secret_file`. `server.public_url` is required. The server reads the IdP's
   discovery document at the first login; when the IdP is down, logins fail with
   "unavailable" and are retried at most every 30 seconds.
3. **Map groups to roles** on the Users page (Group mappings). A mapping applies at
   each member's next login. Deleting it takes the role from its holders at once.
   Instance Admin cannot be mapped.
4. **Once everybody uses single sign-on**, set "Login with a password" to "Instance
   administrators only" in the authentication settings. Keep at least two local
   instance administrators with a second factor. They are the way in when the IdP is
   down or misconfigured.

Accounts and links:

- The first login of an unknown person creates an account without a password
  (`create_accounts`, default on). Off, only people linked beforehand can log in.
- If a local account already has the person's e-mail address, the login is refused
  ("ask your administrator"). Link the account on the user's page (Single sign-on →
  subject; the subject is the `sub` claim, shown in the IdP's admin console) or on
  the host with `triagex user link-identity --username <name> --subject <sub>`
  (`unlink-identity` removes a link).
  Alternatively, set `link_existing_by_email`, which links when the IdP marks the
  address verified. Use that only with an IdP whose people cannot choose their own
  address: whoever controls the address there takes over the account here.
- Name and e-mail address of a linked person come from the IdP at every login.
  Unlinking ends the person's sessions and removes the roles of group mappings.
- A person with an SSO identity **logs in through the IdP only**: their password, if
  they had one, is refused, whatever "Login with a password" says, and administrators
  cannot set one (409 `managed_by_sso`). Instance administrators are the exception
  (break glass). Unlinking the identity restores the password login. An instance
  administrator who lost their password sets it on the host with `triagex user
  set-password`.

Leavers:

- A person removed from the IdP can no longer log in, but TriageX does not hear about
  it. Every night, a job **disables the people with an SSO identity who have not
  logged in through it for 90 days** (from the linking when they never did, and from
  an administrator enabling them again), except instance administrators. Disabling
  ends their sessions; they are no longer assigned by rules or by hand, and e-mails to
  them are skipped. Each one is audited as `user.disable` by `system` with the reason
  `sso_inactive`, and the Security Leads and instance administrators get one
  notification per run ("Inactive accounts disabled").
- The **next SSO login enables the account again** (audited as `user.enable` with the
  reason `sso_login`): whom the IdP lets in is entitled, and someone back from a long
  leave needs no administrator. Accounts disabled by hand stay disabled.
- Change the days in the authentication settings, with `triagex auth
  sso-inactive-days <days>` on the host, or with `PUT /api/v1/settings/auth`
  (`sso_inactive_days`, 0 to 3650; 0 switches it off). Choose more than the longest
  usual absence and the IdP's own session length, or people are disabled while still
  logged in at the IdP; their next login enables them again.
- The Users page shows the last SSO login and filters the people disabled for
  inactivity (`?disabled=sso_inactive`). Within the days, a leaver keeps their roles
  and assignments but cannot log in; remove them at once by disabling the account by
  hand. Provisioning from the IdP (SCIM) is not supported.

Second factor and sessions:

- SSO people get their second factor from the IdP. TriageX does not ask for its own
  TOTP after an SSO login. To require MFA, set `required_acr` to the IdP's value for
  a login with MFA (Keycloak: a level of authentication; Entra ID: conditional access
  instead, since its `acr` is not usable). TriageX then refuses ID tokens without it.
- Roles follow the groups at login. A person removed from a group keeps the role until
  their session ends (`auth.session_idle_timeout`, `auth.session_max_lifetime`). To
  end access at once, disable the account.
- Logout also ends the login at the IdP when its discovery document has an
  `end_session_endpoint`.

Troubleshooting: refused logins are in the audit log as `auth.sso_failure`, with the
reason and the subject. Login page messages and their causes:

| Message reason | Cause |
|---|---|
| `failed` | The ID token was rejected (issuer, audience, signature, expiry, nonce, `acr`, malformed groups) or the state did not match. Check the clock of both servers and the `issuer` spelling. |
| `unavailable` | Discovery or the token endpoint could not be reached. |
| `expired` | The login took longer than ten minutes, or the browser lost the login cookie. |
| `denied` | The IdP answered with an error, for example when the person cancelled. |
| `account_exists`, `not_provisioned`, `disabled` | Account rules (above). |

Trying it locally: the Compose profile `sso` runs Keycloak with a development realm
(`deploy/compose/docker-compose.yml`, comment at the top).

## Jira

Teams create Jira issues from findings; TriageX shows the issue's status on the finding
and comments on the issue when the scanners stop reporting its findings.
Jira Cloud and Jira Data Center (or Server) are supported.

1. **Create a technical account in Jira.** Every issue is created by this account.
   Give it, in the projects that teams will use, the permissions to browse projects,
   create issues, add comments and transition issues, and nothing else.
   - Jira Cloud: an API token of the account (id.atlassian.com → Security → API
     tokens); TriageX needs the account's e-mail address and the token.
   - Jira Data Center: a personal access token of the account (profile → Personal
     access tokens).
2. **Allow the network** if Jira runs in an internal network. TriageX connects only to
   public addresses by default: loopback, private, link-local (cloud metadata),
   CGNAT and other special-purpose addresses, and Azure's platform address
   (168.63.129.16), are refused when connecting, whatever the name resolves to. List
   the Jira server's network in the configuration file:

   ```yaml
   integrations:
     allowed_networks: ["10.20.0.0/16"]   # CIDRs; a single host is /32 or /128
     timeout: 30s                        # per request, 1s to 5m
   ```

   Requests use HTTPS and do not follow redirects; give the base URL that Jira
   answers on directly (for Data Center with a context path, include it:
   `https://jira.example.com/jira`). The certificate must be trusted by the system's
   certificate store, or by the certificates of `integrations.ca_file`: a PEM file
   of an internal CA, at most 1 MiB, with certificates only. It adds to the system
   store for integrations only (single sign-on and e-mail are not affected); the
   server does not start when it cannot be read or holds anything else, and it is
   read at start.

   ```yaml
   integrations:
     ca_file: /etc/triagex/internal-ca.pem   # env: TRIAGEX_INTEGRATIONS__CA_FILE
   ```

   `allow_http: true` permits plain HTTP for test setups only; the token then travels
   unencrypted. **Proxies are not supported**: the `HTTP(S)_PROXY` variables are
   ignored, so Jira must be reachable directly.
3. **Add the connection** as an Instance Admin under Jira in the navigation, and test
   it. The test shows the account's name or why it failed (`refused_by_policy` means
   step 2). The token is encrypted with the secrets key ring and never shown again;
   `triagex secrets rotate` re-encrypts it with the other secrets. Changing the URL,
   type or e-mail address needs the token again.
4. **Map products.** Whoever manages a product chooses the connection, project, issue
   type and, optionally, the status that issues move to when all their findings are
   mitigated, on the product page. TriageX checks the choice with Jira.

What issues contain: title, severity, kind, vulnerability ID, package or location,
product, asset, open versions, the requesting person and a link to the finding
(`server.public_url` must be set for the link). The scanners' descriptions and
remediation texts are included only with the connection's "Include scanner
descriptions"; a Jira Cloud site is a third party.

Synchronization runs every 5 minutes: it reads the status, assignee and resolution of
the linked issues, and comments on issues whose findings were all mitigated or one of
them reported again. Jira's status never changes a finding. Failures are shown on the
connection (Jira unreachable, credentials refused, rate limit) and on the finding
(failed issue creation, comments and transitions, and an issue that could not be
read, which does not stop the others). Issues that Jira no longer finds are marked
"Not found in Jira" and read again once a day. After fixing a connection,
`triagex jira sync` runs a synchronization at once instead of waiting; it waits for a
run of the server that is still going, prints each connection's result and exits with
an error when one failed (the comments it queues are sent by the server). For a connection with
20,000 issues, TriageX's own work takes about 5 seconds; Jira's answer time for 200 searches
comes on top.

TriageX never repeats a write that Jira may have carried out: when creating an issue
or a comment times out after the request was sent, or Jira (or a gateway in front of
it) answers 502 or 504, the issue is marked "may have been created" (or the comment
"may have been written") instead of being retried. Check Jira: if the issue exists,
**link it** on the finding with "Link existing issue" and its key; otherwise unlink
the failed issue and request it again. The same action links issues that were opened
by hand. Only 429 and 503, which Jira answers instead of processing, and errors before
sending are retried, with Jira's `Retry-After`. Disabling a connection stops creation
and synchronization; a connection in use cannot be deleted.

To try the integration locally, start the Compose stack with the `jira` profile: a
fake Jira Data Center at `https://fakejira:8443` (token `test-jira-token`), trusted
through `integrations.ca_file`, on a network the server is allowed to reach. Its
issues and comments are listed at http://localhost:8095/issues; it keeps them in
memory. The end-to-end script (`scripts/e2e-import.sh`) needs this profile.

```sh
TRIAGEX_INTEGRATIONS_ALLOWED_NETWORKS=10.89.250.10/32 \
TRIAGEX_INTEGRATIONS_CA_FILE=/var/lib/fakejira/ca.pem \
  docker compose -f deploy/compose/docker-compose.yml --profile jira up -d --build --wait
```

### Checking a Jira Cloud site by hand

Before relying on a Jira Cloud site, and after a Jira Cloud API change, check once on a
test project:

1. Add the connection (kind Cloud, the account's e-mail address and API token) and
   test it: the account's display name is shown.
2. Map a test product to the test project, with a done status.
3. Create an issue from one finding and one for a selection of two; both appear in
   Jira with the fields above and the link back to the finding.
4. Move an issue in Jira and assign it; after `triagex jira sync` the finding shows the
   status and assignee.
5. Upload a report without one of the findings: after `triagex jira sync` the issue has
   one comment and is in the done status.
6. Delete an issue in Jira: after a synchronization the finding shows "Not found in
   Jira" and the connection shows no error.
7. Link an existing issue by key; an issue of another project is refused.
8. Escaping: create an issue from a finding whose title or location holds Jira markup
   (`*bold*`, `{code}`, `[x|https://example.com]`, `@mention`); Jira shows it as
   written, without formatting, links or mentions.

## Assignment rules

New findings can be assigned on import, without anyone reading them first.
Rules only fill an empty assignee; an assignment by hand is never replaced.

1. **Product rules.** On the product page, whoever manages the product keeps an
   ordered list of `pattern → person`, optionally limited to one asset. Patterns use
   the `CODEOWNERS` syntax (`/services/payments/`, `*.tf`, `docs/**`); `package:` patterns
   match packages (`package:pkg:npm/lodash`, `package:openssl*`), also of findings
   without a path such as container images. The first matching rule wins.
2. **`CODEOWNERS` files.** Pipelines send the repository's file with the report:

   ```sh
   triagexctl scan upload --product shop --asset https://github.com/acme/shop \
     --format sarif --codeowners .github/CODEOWNERS results.sarif
   ```

   The file (at most 64 KiB) is kept for the scan's asset; the latest upload wins.
   Paths not covered by a product rule go to the first owner of the file's last
   matching line who is a TriageX person: `@handle` must equal the person's username,
   an e-mail address the person's address. Team handles (`@org/team`) are skipped,
   since TriageX does not know their members; name people or add product rules.
3. **Check** with the test on the product page: it shows which rule or line decides a
   path or package and which owners were skipped and why.
4. **Apply** the rules to the product's open findings that are still unassigned with
   "Apply to unassigned findings" (a job; the product page shows its progress).

A person is assigned only while they are active and can see the product's findings,
as for a manual assignment. A rule of a person who lost access is marked on the
product page and assigns nobody. Each scan reports the findings it assigned and the
skipped owners (`triagexctl` prints them). Assignees are notified like for any
assignment: at once unless they chose otherwise, and one notification stands for many
findings.

## Quotas

Authorized users and tokens are bounded so that a careless pipeline or a leaked token
cannot fill the disk or load the database:

| Limit | Setting | Default | When reached |
|---|---|---|---|
| Stored reports per product (uploaded bytes, until retention deletes them) | `import.product_quota` | 20 GiB | `409 quota_exceeded`; nothing of the upload is kept |
| Queued and processing scans per product | `import.max_queued_scans` | 50 | `429 queue_full`, `Retry-After: 30` |
| Concurrent uploads per account | `import.max_concurrent_uploads` | 4 | `429 too_many_uploads`, `Retry-After: 10` |
| Assets per product (archived ones included) | `catalog.max_assets_per_product` | 1,000 | `409 limit_reached`; imports fail with `limit_reached` |
| Versions per asset that are not archived | `catalog.max_active_versions_per_asset` | 1,000 | as above |
| Comments per finding | — | 1,000 | `409 limit_reached` |
| Size of one attachment | `attachments.max_size` | 25 MiB (1 MiB to 512 MiB) | `413` |
| Attachments per finding, and pending attachments per person | — | 200, 50 | `409 limit_reached` |
| Drafts per assessment, and files per draft or assessment | — | 1,000, 50 | `409 limit_reached` |
| Drafts published at once | — | 200 | `422` on `draft_ids` |
| Duration of a finding list query, and of each query of a dashboard or trend | `database.query_timeout` | 10 s | `503 query_timeout` |
| Concurrent full-text title searches | — | 1 per user, 4 per instance | `503 search_busy`, `Retry-After: 2` |
| Concurrent live product dashboards | — | 1 per user, 4 per instance | `503 busy`, `Retry-After: 2` |
| Tags in the tag catalog | — | 500 | `409 too_many_tags` |
| Own tags per product or asset | — | 20 | `422` on `tags` |
| Rows of one export of the findings list | `export.max_rows` | 100,000 (at most 1,000,000) | `422 export_too_large` before any row |
| Concurrent exports | — | 1 per user, 3 per instance | `429 export_busy`, `Retry-After: 5` |
| Duration of one export, request to last row | `export.timeout` | 5 min | the connection is closed; the download fails |

- The quota covers a product's stored reports and its attachments together.
  The product page shows the sum against the quota and warns from
  90 %. The Security Lead (or anyone with `catalog.manage` in the global scope) can give a
  product its own quota in the product form; the change is audited as `product.update`.
  Team Owners cannot raise their own.
- `import.product_quota` must be at least `import.max_upload_size`. Size the disk for
  the sum of the quotas you allow, plus the database.
- `triagexctl` retries `429` and `503` and waits for `Retry-After` (at most 2 minutes).
- The dashboard jobs (`metrics.refresh`, `metrics.snapshot`) and `triagex metrics
  backfill` run without `database.query_timeout`: they must finish on the largest
  products. The live dashboard of a product with half a million findings takes a few
  seconds, well below the default; raise the timeout if larger products
  answer `query_timeout`. The web UI explains both 503s and loads again only when the
  user asks.
- An upload slot left by a crashed server expires after `import.upload_timeout` plus a
  minute.
- The search limit is counted per instance.
- Grouping findings by rule needs one product, asset or version (`422`
  otherwise): it reads every matching finding, about 0.4 s for a product of 50,000
  findings. On a product with half a million findings, narrow the filters (active,
  tool) to stay under `database.query_timeout`.
- An import of a report with many targets holds the import lock of every target asset
  for its whole transaction (about 20 s for 1,000 hosts with 50,000 findings on the
  reference machine). Another import of one of those assets waits for it (up
  to 10 minutes); confirming held mitigations on such an asset waits at most 20 s and
  then answers `409 import_running`: retry it when the import has finished.

## Dashboard trends

What each number counts is in [How TriageX decides](how-triagex-decides.md#trends).

The periodic job `metrics.snapshot` (every 10 minutes, one instance at a time) writes
each UTC day once, as soon as it is over. A run in the first hour of a day
captures the previous day from the live data. A later run, for example after the
server was down over midnight, reconstructs it instead. Days missed while the server was
down are reconstructed as well. Reconstructed days are marked in the API and drawn
dashed or faded in the UI.

The history of a new installation starts with the day before its first run. To reconstruct
days again, or earlier days, from the findings' history, run:

```sh
triagex metrics backfill --since 2027-01-01
```

- `--until` defaults to yesterday. The command reconstructs at most two years and never
  overwrites a day captured live. Running it again replaces earlier reconstructions.
- It runs against a live instance and waits up to a minute for a running snapshot.
- Reconstructed days use today's severities, triage states and version states, so a
  finding that was risk accepted last month is not active on any reconstructed day. The
  same applies to findings of archived assets, products and teams.
- It reconstructs about a day per second: 730 days took 14 minutes at 5 million
  findings.

Trend rows are kept without limit, at about 1.1 million small rows a year with 500
products.

## E-mail notifications

TriageX always shows notifications in the web UI. It also sends them by
e-mail when a mail server is configured. Without `email.smtp.host`, it sends no e-mail
and opens no outbound connection for notifications.

```yaml
server:
  public_url: https://triagex.example.com   # e-mails link here; required with e-mail
email:
  smtp:
    host: smtp.example.com
    port: 587
    tls: starttls          # or implicit (usually port 465), or none
    username: triagex
    password_file: /run/secrets/triagex_smtp_password
    from: "TriageX <triagex@example.com>"
```

- With `starttls`, the server must offer STARTTLS. TriageX verifies its certificate
  against the system roots, for `host`. With `none`, messages and the password travel
  unencrypted, and the server logs a warning at start. Use `none` only for a relay on
  the same host or network. Without TLS, the standard library sends a password only to
  `localhost`.
- Check the settings before starting the server. This command sends at once and needs
  no database:

  ```sh
  triagex email test admin@example.com
  ```

- Who hears about what is in [How TriageX decides](how-triagex-decides.md#notifications).
- People need an e-mail address on their account. Each person chooses per event:
  immediately, in the daily digest or off, with or without e-mail. They also choose
  the language of their e-mails; `notifications.default_locale` applies until they do.
  Account security notifications (second factor, recovery codes, password changes) are
  always sent.
- What an e-mail contains: the event, the product, the finding title and severity,
  who did it, and a link. Descriptions, evidence, locations and comments are never
  included. With `notifications.email_content: minimal`, it contains only the event
  and the link, for mail systems you do not control.

| Setting | Default | Meaning |
|---|---|---|
| `notifications.digest_hour` | 7 | Hour (UTC) after which the daily digest is sent |
| `notifications.email_hourly_limit` | 20 | Immediate e-mails per person and hour; the rest wait for the digest |
| `notifications.email_content` | `full` | `minimal`: the event and a link only |
| `notifications.default_locale` | `en` | Language of e-mails to people who chose none (`en`, `de`) |
| `notifications.retention` | 90 days | How long in-app notifications are kept |
| `notifications.delivery_retention` | 30 days | How long the e-mail delivery log is kept |

Every e-mail is a job (`notify.email`). A failed send is retried up to 10 times with
backoff (about 2.5 hours in all) and then marked failed. Before every attempt the job
checks the recipient again: an e-mail is not sent, and is marked "Not sent"
(`skipped`), when the person was disabled (`inactive`), their address was changed
(`address_changed`), or they lost access to the product, also by a move of the product
to another team (`no_access`). Instance administrators see sent, waiting, failed and
skipped e-mails, with the mail server's last answer or the reason, on the "E-mail" page
(`GET /api/v1/email/deliveries`).

To try notifications locally, start the Compose stack with the `mail` profile. Mailpit
catches every e-mail and shows it at http://localhost:8025:

```sh
TRIAGEX_SMTP_HOST=mailpit docker compose -f deploy/compose/docker-compose.yml \
  --profile mail up -d --build --wait
```

At scale (measured with 5.3 million findings): the hourly deadline scan
reads the counted active findings due in its window (7 days back, 90 ahead; 712,800
there) in about 4 s. A run that announces 92,750 findings at once takes about 24 s, with no
transaction longer than 0.7 s; most of them reach people through the daily digest. 5,000 events of bulk
actions are delivered in about 1.3 s, and the unread count of a person with 10,000
notifications takes about 10 ms.

Mailpit keeps the e-mails in memory: they are gone when its container stops. The
end-to-end script (`scripts/e2e-import.sh`) needs this profile and reads the e-mails
through Mailpit's API.

## Tags

Security Leads keep the instance's tag catalog on the "Tags" page; Team
Owners and the security team apply its tags to the products and assets they manage.
Findings filter by the tags of their asset (its own and its product's), by
environment and by exposure; the dashboards filter by product tags.

- Tag names are visible to everybody who sees part of the catalog, whatever team they
  are in. Do not put confidential names in tags (an unannounced acquisition, a
  customer); use a neutral key and the description, which is visible too, or keep such
  groups out of TriageX.
- A tag's name never changes, because saved filters and links refer to it. To rename
  one, create the new tag, apply it, and delete the old one. Deleting a tag removes it
  from every product and asset; the audit event says how many.
- Tag changes on products and assets are in their audit events (`product.update`,
  `asset.update`) with the old and the new list.

## Exports

People with `finding.export` (Security Lead, Security Analyst, Security Auditor,
Security Champion, Team Owner) export the findings list as it is filtered and
sorted, with the "Export CSV" and "Export JSON" buttons on the findings page or
`GET /api/v1/findings/export?output=csv|json` with the list's query parameters.

- An export holds only findings of products where the person holds `finding.export`.
  Someone who views a team as Team Member and owns another exports only the second.
- Every export is in the audit log (category "Finding exports", action
  `finding.export`) with the format, the filters, the sort and the number of rows. It
  is recorded before the first row is sent, so an interrupted download is audited too.
- The server counts the rows first and refuses more than `export.max_rows`. The count
  and all rows are read from one consistent view of the database: rows that change
  during the export are exported as they were when it started. An export holds one
  database connection until it ends, so the concurrency limits keep exports from
  starving the pool (`database.max_open_conns`, default 25).
- Exports are streamed in batches of 5,000 rows. Measured at 5.3 million findings:
  100,000 rows in about 5 seconds, with about 20 MB of server memory.
- The `link` column points at `server.public_url`; it stays empty when that is not set.
- CSV files are UTF-8 with a byte order mark. Cells that a spreadsheet would read as a
  formula (starting with `=`, `+`, `-`, `@`, a tab or a carriage return) start with an
  apostrophe; strip it if you process the file with a program. JSON exports keep every
  value unchanged.
- The limits are per server process, like the search limits. If you run several
  instances behind a load balancer, multiply them by the number of instances.

## License policy

The license policy decides which licenses of components give findings. A new installation
uses the [default categories](how-triagex-decides.md#licenses); a Security Lead (`risk_policy.manage`)
changes it on the License policy page or with `PUT /api/v1/license-policy`, audited
as `license_policy.update` with the old and new policy.

- **After a policy change** the job `license.reevaluate`, enqueued with the change, applies
  it to the components already stored: within seconds for small installations, in about a
  minute for 20 million version components. The page shows "being re-evaluated" until
  then. Only scopes with a license whose rating
  changed are touched; versions that are end of life or archived keep their findings.
  The run is in the server log (`license policy applied`, with the counts).
- New SPDX license list versions come with TriageX releases.

## Vulnerability intelligence

TriageX marks findings whose CVE is in the CISA catalog of Known Exploited
Vulnerabilities (KEV) and shows their EPSS score. Both come from files that
an Instance Admin (`settings.manage`) loads; nothing is downloaded unless switched on.

- **Loading by hand:** download `known_exploited_vulnerabilities.json` from CISA and
  `epss_scores-YYYY-MM-DD.csv.gz` from FIRST, then upload them on the page
  Vulnerability intelligence, or on the server:

  ```sh
  triagex intel load --kev known_exploited_vulnerabilities.json --epss epss_scores-2026-12-08.csv.gz
  ```

  A file with fewer than half the entries of the current data, or an older date, is
  refused as implausible; check it, then load it with `--force` (or "Load it anyway").
  Loading the same file again changes nothing. Every load is audited as `intel.load`
  with the file's SHA-256, date and entry count.
- **Daily download:** switch it on with the page's checkbox (`PUT
  /api/v1/intel/download`, audited as `intel.download_update`). The server then fetches
  both files every 6 hours from `https://www.cisa.gov` and
  `https://epss.empiricalsecurity.com`, through the same outbound client as Jira: it needs
  HTTPS access to these two hosts, ignores proxy environment variables and trusts the
  certificates of `integrations.ca_file` besides the system's. Failures are shown on
  the page; after 3 days Instance Admins are notified once.
- **Findings follow within minutes:** the job `intel.apply` updates them and their
  risk scores in the background (about two minutes for the first EPSS file over 5
  million findings, seconds for a daily file); the page says "Updating findings" until
  then.
- **Staleness:** EPSS data older than 7 days and a KEV catalog older than 14 days
  (by the files' own dates) are marked stale and announced to Instance Admins once. They
  stay in use until newer files are loaded.

## Risk score

Every finding has a risk score from 0 to 100 and a priority P1 to P4. The formula and the
default weights are in [How TriageX decides](how-triagex-decides.md#risk-score).

- **Weights:** Security Leads (`risk_policy.manage`) change them on the page Risk policy
  (`PUT /api/v1/risk-policy`, audited as `risk_policy.update` with the old and new
  document). Everybody who views findings reads them there.
- **After a change** the job `risk.recompute` scores the findings again in the
  background, product by product in batches of 1,000 (3.5 to 7 minutes for 5.3 million findings on
  the measurement machine); the page shows how
  many products are waiting, and the finding page marks a score that is about to change.
  Changes of an asset's or product's criticality, exposure, environment or tags are
  picked up the same way within a minute. Imports, severity overrides and intelligence
  loads score their findings at once.
- **Tags** the policy weighs cannot be deleted (409 `tag_in_risk_policy`); remove them
  from the policy first.
- **Checking:** `triagex findings verify` also compares every stored score with the
  policy in force (products waiting for the job are skipped).
- **Storage:** the recompute commits a transaction about every 50 ms. On storage with
  uneven fsync latency (consumer SSDs without DRAM cache) some of them wait up to about
  a second; on the measurement machine they came every five seconds, with the file
  system's journal commits, while MySQL itself waited for nothing. Imports
  and triage share that latency; put the database on storage with steady write latency
  for large instances. The seed tool's `-measure-risk` reports such transactions with
  their statements and InnoDB's counters.

## Attachments

People who can comment on or triage a finding attach files to comments, decisions and
proposals. Files are stored like reports, under `storage.path/attachments/`,
unchanged and not encrypted by TriageX: include the directory in the encrypted backups
of the reports. The accepted types are in
[How TriageX decides](how-triagex-decides.md#attachments).

- `attachments.max_size` bounds one file (25 MiB by default, 1 MiB to 512 MiB). The
  request has the time of report uploads, `import.upload_timeout`; behind a reverse
  proxy allow request bodies of the same size.
- Attachments count against the product's storage quota with its reports
  (`import.product_quota` or the product's own quota, see Quotas).
- Files that nobody attaches within 24 hours expire. The job `attachment.cleanup` runs
  every 15 minutes: it expires them and deletes the files of every removed attachment
  from storage, also those a crash left behind. A file missing from storage is logged
  (`an attachment file is missing from storage`, with its key) and answered as removed.
- A screenshot that shows a password is removed for everyone by a Security Lead or a
  global Security Analyst ("Purge" on the finding page, with a reason, audited as
  `attachment.purge`). The file is deleted from storage, not from backups taken before.
- TriageX does not scan attachments for malware and never opens archives. If your
  policy requires scanning, scan `storage.path/attachments/` on the host.

## Manual findings and assessments

Security Leads, Security Analysts and Security Champions enter findings by hand on an
asset ("Enter finding"); Security Leads and Analysts run assessments, in which testers
write drafts that a manager publishes. Give external pentesters the role
**Security Tester** on the products under test (a team scope shows them every finding of
the team), and list them as testers on the assessment; SSO groups can map to the role.

- Each publication, direct entry and retest is a scan of format `manual` uploaded by
  the person; it has no report (`download-scan-report` answers 404 `no_report`), so
  report retention has nothing to delete.
- Draft files count against the product's storage quota; files of an assessment (scope
  documents, the final report) belong to no product and count against no quota, at most
  50 per assessment. Both live under `storage.path/attachments/`.
- `triagex findings verify` reports findings with an unknown source type, and
  manual findings without their row in `manual_findings` or the other way round.
- A product or asset that an assessment or a draft refers to, also a deleted one, cannot
  be deleted (409 `not_empty`); archive it instead.
- Publishing waits for the import locks of the drafts' assets (at most 30 s, then 429),
  so a large publication delays scanner imports of those assets briefly.

## Archiving assets, products and teams

[How TriageX decides](how-triagex-decides.md#assets-and-versions) says what archiving
changes. In operation:

- The request only counts the findings that stop counting and stores the change. The job
  `sla.recompute` then updates the findings in batches of 1,000 at its next run, within a
  minute; global and team dashboards follow with their next refresh. The same applies to
  restoring.
- While an import into the asset is running, archiving the asset or its product waits
  for it. Archiving the team does not wait; the findings of the import are counted right
  after it ends.
- The audit events `asset.archive`, `product.archive` and `team.archive` name the findings
  that stopped counting (`counted_findings`) and the overdue ones (`overdue_findings`).
  They are counted just before the change, which takes a few seconds for a product with
  hundreds of thousands of findings and locks nothing. Findings that an import adds in
  these seconds, or that a running import adds to an archived team, can be missing from
  the numbers; they stop counting all the same.
- `triagex findings verify` knows the rule. In the minutes until the job has run, it can
  report findings with an old `counted_active_count`; run it again afterwards.

## Version archiving

Every scanned branch becomes a version, and its findings count in the SLAs until the
version is archived ([what each state means](how-triagex-decides.md#assets-and-versions)). An hourly job archives `active` versions that had no scan for a
number of days. Archived versions stop counting in dashboards and SLAs and
free a slot of `catalog.max_active_versions_per_asset`; a new scan reactivates them.

- **At first the job runs as a dry run**: it only counts what it would
  archive. An Instance Admin reviews the stale versions on the products page
  ("Automatic version archiving") and switches the mode to "Enabled", or to
  "Disabled". The change is in the audit log (category "System settings",
  `settings.version_archiving_update`).
- Defaults: branches after 30 days without a scan, releases never. 0 never archives;
  at most 3,650 days. A product's managers (`catalog.manage`) can set the product's own
  thresholds on its page, for example 0 for a product whose old branches must keep
  counting.
- Never archived: an asset's default version (the one the dashboards show),
  `maintained` and end-of-life versions, versions of archived assets, products and
  teams. A version that was never scanned counts from its creation.
- At most 5,000 versions are archived per run; the rest follow in the next hours. Each
  one is audited as `version.update` by `system` with the threshold, its last scan and
  its open findings, and its version list shows "archived automatically".
- When archived versions had open findings, the Security Leads are notified ("Versions
  archived automatically"): one notification per product and run with the
  number of versions and open findings, in the daily digest unless they choose
  otherwise. Versions without open findings are archived silently.
- The last scan of a version is the upload time of its newest scan. Report retention does not
  change it: it deletes the files, not the scans.
- The job and its result are in the server log (`version archiving`, with the counts)
  whenever a version is stale.

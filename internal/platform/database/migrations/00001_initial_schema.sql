-- The database schema.
--
-- Conventions: enumerated columns are VARCHAR with CHECK constraints rather than ENUM, so
-- that adding a value is a constraint change instead of a table rebuild, and the values
-- read the same in SQL, Go and the API. Foreign keys are ON DELETE RESTRICT unless a
-- comment says otherwise: a team, product or asset can only be deleted once it is empty,
-- and the application maps the resulting error to a "not empty" conflict, so that the
-- database is the single source of truth for it. Times are DATETIME(6) in UTC.
--
-- A table is created after the tables it refers to. Circular references cannot be ordered
-- that way (assets and versions; findings, triage decisions and proposals): the foreign keys
-- that close a circle are added by an ALTER TABLE once both tables exist.
--
-- The triggers that make the audit log, the finding history and the decision and proposal
-- rows append-only are the next migration, a Go migration (triggers.go): sqlc reads this
-- directory as the schema and cannot parse CREATE TRIGGER.

-- +goose Up

-- -----------------------------------------------------------------------------
-- Instance settings and background jobs
-- -----------------------------------------------------------------------------

-- Instance-wide settings (e.g. version auto-archiving). Values are JSON documents
-- validated by the application.
CREATE TABLE instance_settings (
    setting_key   VARCHAR(128) NOT NULL,
    setting_value JSON         NOT NULL,
    created_at    DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at    DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (setting_key)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- The job queue. Workers claim due jobs with SELECT ... FOR UPDATE SKIP LOCKED
-- (READ COMMITTED), so concurrent workers and instances never block each other.
CREATE TABLE jobs (
    id           BIGINT          NOT NULL AUTO_INCREMENT,
    -- What to do, e.g. "scan.process"; workers only claim kinds they can handle.
    kind         VARCHAR(64)     NOT NULL,
    payload      JSON            NOT NULL,
    -- pending → running → succeeded, or back to pending for a retry, or dead when
    -- the attempts are exhausted or the error is permanent.
    state        VARCHAR(16)     NOT NULL DEFAULT 'pending',
    -- Earliest start (enqueue time, or the end of the retry backoff).
    run_at       DATETIME(6)     NOT NULL,
    -- Attempts started so far, counted when a job is claimed.
    attempts     INT             NOT NULL DEFAULT 0,
    max_attempts INT             NOT NULL,
    -- The worker holding a running job and until when; renewed while it runs.
    locked_by    VARCHAR(128)    NOT NULL DEFAULT '',
    locked_until DATETIME(6)     NULL,
    last_error   VARCHAR(2000)   NOT NULL DEFAULT '',
    -- Optional deduplication key, e.g. one cleanup job per day across instances.
    unique_key   VARCHAR(191)    NULL COLLATE utf8mb4_bin,
    created_at   DATETIME(6)     NOT NULL,
    updated_at   DATETIME(6)     NOT NULL,
    finished_at  DATETIME(6)     NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_jobs_unique_key (unique_key),
    -- Claiming: due pending jobs in order.
    KEY ix_jobs_claim (state, run_at, id),
    -- Expired leases and pruning of finished jobs.
    KEY ix_jobs_state_lease (state, locked_until),
    KEY ix_jobs_state_finished (state, finished_at),
    CONSTRAINT ck_jobs_state CHECK (state IN ('pending', 'running', 'succeeded', 'dead')),
    CONSTRAINT ck_jobs_attempts CHECK (attempts >= 0 AND max_attempts >= 1)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- -----------------------------------------------------------------------------
-- Teams, accounts and sign-in
-- -----------------------------------------------------------------------------

CREATE TABLE teams (
    id          BIGINT          NOT NULL AUTO_INCREMENT,
    -- URL- and CLI-friendly key, [a-z0-9-], validated by the application.
    slug        VARCHAR(64)     NOT NULL COLLATE utf8mb4_bin,
    name        VARCHAR(128)    NOT NULL,
    description VARCHAR(2000)   NOT NULL DEFAULT '',
    -- Archived teams are read-only and hidden from lists by default.
    archived_at DATETIME(6)     NULL,
    created_at  DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at  DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_teams_slug (slug),
    -- Case- and accent-insensitive (table collation): "Payments" and "payments" are
    -- the same team for humans.
    UNIQUE KEY uq_teams_name (name)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- People and service accounts. Service accounts are users of kind "service": they have no
-- password, never log in and belong to a team or (owner_team_id NULL) to the instance.
-- People are never deleted, only disabled.
CREATE TABLE users (
    id                   BIGINT          NOT NULL AUTO_INCREMENT,
    kind                 VARCHAR(16)     NOT NULL DEFAULT 'human',
    owner_team_id        BIGINT          NULL,
    -- Lowercase [a-z0-9._-], validated by the application; binary collation so that
    -- uniqueness is exact and never accent- or case-folded.
    username             VARCHAR(64)     NOT NULL COLLATE utf8mb4_bin,
    -- Stored lowercase; NULL when unknown. Unique when present.
    email                VARCHAR(254)    NULL,
    -- Language of e-mails; NULL: notifications.default_locale.
    locale               VARCHAR(5)      NULL,
    display_name         VARCHAR(128)    NOT NULL,
    -- Argon2id hash in PHC string format. NULL: no local password (service accounts,
    -- people who only use single sign-on).
    password_hash        VARCHAR(255)    NULL,
    password_changed_at  DATETIME(6)     NULL,
    -- Set by password resets of an administrator (and by the CLI with --temporary);
    -- restricts the user's sessions to changing the password.
    password_must_change BOOLEAN         NOT NULL DEFAULT FALSE,
    -- Consecutive failed logins since the last success; drives login throttling.
    failed_logins        INT             NOT NULL DEFAULT 0,
    locked_until         DATETIME(6)     NULL,
    last_login_at        DATETIME(6)     NULL,
    disabled_at          DATETIME(6)     NULL,
    -- sso_inactive: disabled by the daily job because the person has not logged in
    -- through single sign-on for auth.sso_inactive_days. A successful SSO login enables
    -- such an account again, and never one disabled by hand (manual, or no reason when
    -- written by hand in the database).
    disabled_reason      VARCHAR(16)     NULL,
    -- The last time an administrator enabled the account: the inactivity counts from it,
    -- so that an account enabled again is not disabled by the next run.
    enabled_at           DATETIME(6)     NULL,
    created_at           DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at           DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_users_username (username),
    UNIQUE KEY uq_users_email (email),
    KEY ix_users_kind_username (kind, username),
    KEY ix_users_owner_team (owner_team_id),
    -- A team with service accounts is not empty.
    CONSTRAINT fk_users_owner_team FOREIGN KEY (owner_team_id) REFERENCES teams (id) ON DELETE RESTRICT,
    CONSTRAINT ck_users_kind CHECK (kind IN ('human', 'service')),
    CONSTRAINT ck_users_service CHECK (kind = 'service' OR owner_team_id IS NULL),
    CONSTRAINT ck_users_service_password CHECK (kind = 'human' OR password_hash IS NULL),
    CONSTRAINT ck_users_locale CHECK (locale IN ('en', 'de')),
    CONSTRAINT ck_users_disabled_reason
        CHECK (disabled_reason IS NULL OR (disabled_at IS NOT NULL AND disabled_reason IN ('manual', 'sso_inactive')))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- Browser sessions.
CREATE TABLE sessions (
    -- SHA-256 of the session token. The token itself only exists in the user's cookie,
    -- so read access to this table does not allow session hijacking.
    id                  BINARY(32)       NOT NULL,
    user_id             BIGINT           NOT NULL,
    created_at          DATETIME(6)      NOT NULL,
    last_seen_at        DATETIME(6)      NOT NULL,
    -- Absolute expiry; the idle timeout is checked against last_seen_at.
    expires_at          DATETIME(6)      NOT NULL,
    client_ip           VARCHAR(45)      NOT NULL,
    user_agent          VARCHAR(512)     NOT NULL,
    auth_method         VARCHAR(16)      NOT NULL DEFAULT 'password',
    -- SSO sessions keep the ID token as the hint of RP-initiated logout: the key of
    -- secrets.keys_file that encrypted it, and nonce, ciphertext and tag (AES-256-GCM).
    -- Both are empty without one. Larger ID tokens are not kept, and logout then names
    -- the client instead.
    id_token_key_id     VARCHAR(32)      NOT NULL DEFAULT '',
    id_token_ciphertext VARBINARY(16384) NOT NULL DEFAULT '',
    PRIMARY KEY (id),
    KEY ix_sessions_user (user_id),
    KEY ix_sessions_expires (expires_at),
    CONSTRAINT fk_sessions_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT ck_sessions_auth_method CHECK (auth_method IN ('password', 'oidc'))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- API tokens of service accounts.
CREATE TABLE api_tokens (
    id           BIGINT          NOT NULL AUTO_INCREMENT,
    -- The service account the token authenticates as.
    user_id      BIGINT          NOT NULL,
    name         VARCHAR(128)    NOT NULL,
    -- SHA-256 of the token. The token itself is only shown once, when it is created.
    token_hash   BINARY(32)      NOT NULL,
    -- The first characters of the token ("tgx_ABCD"), to recognize it in the UI.
    hint         VARCHAR(16)     NOT NULL,
    created_at   DATETIME(6)     NOT NULL,
    -- The user who created the token; NULL for the CLI. No foreign key, like the audit log.
    created_by   BIGINT          NULL,
    expires_at   DATETIME(6)     NOT NULL,
    last_used_at DATETIME(6)     NULL,
    last_used_ip VARCHAR(45)     NOT NULL DEFAULT '',
    PRIMARY KEY (id),
    UNIQUE KEY uq_api_tokens_hash (token_hash),
    UNIQUE KEY uq_api_tokens_name (user_id, name),
    CONSTRAINT fk_api_tokens_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- Failed logins and failed current-password checks are counted per client address (IPv6
-- per /64) in a fixed window that starts with the first failure. Beyond
-- auth.client_max_failures, further attempts from the client are refused before any user
-- lookup or password hashing. Only failures write; a periodic job deletes rows whose
-- window has passed. All instances share the table.
CREATE TABLE login_throttle (
    -- The client address, or its /64 prefix for IPv6 ("2001:db8:1:2::/64").
    client_key        VARCHAR(64)  NOT NULL,
    window_start      DATETIME(6)  NOT NULL,
    failures          INT          NOT NULL,
    -- Whether the throttling of this window has been recorded in the audit log.
    throttled_audited BOOLEAN      NOT NULL DEFAULT FALSE,
    PRIMARY KEY (client_key),
    KEY ix_login_throttle_window (window_start)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- Multi-factor authentication. A person has at most one confirmed and at most one pending
-- factor of each type; TOTP is the only type. The TOTP key is stored encrypted with the
-- secrets key ring (secrets.keys_file, AES-256-GCM, bound to the purpose and the user), so
-- a dump of this table alone does not clone a factor.
CREATE TABLE user_mfa_factors (
    id                 BIGINT         NOT NULL AUTO_INCREMENT,
    user_id            BIGINT         NOT NULL,
    type               VARCHAR(16)    NOT NULL,
    -- The key of secrets.keys_file that encrypted the secret.
    key_id             VARCHAR(32)    NOT NULL,
    -- Nonce, ciphertext and tag (AES-256-GCM).
    secret_ciphertext  VARBINARY(256) NOT NULL,
    -- The last accepted TOTP time step: codes of this step or earlier are replays.
    last_used_step     BIGINT         NULL,
    created_at         DATETIME(6)    NOT NULL,
    -- NULL while the enrollment waits for its first code.
    confirmed_at       DATETIME(6)    NULL,
    -- Set exactly while pending: an unconfirmed enrollment is discarded then.
    pending_expires_at DATETIME(6)    NULL,
    last_used_at       DATETIME(6)    NULL,
    state              VARCHAR(9) AS (IF(confirmed_at IS NULL, 'pending', 'confirmed')) STORED NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_user_mfa_factors_user_type_state (user_id, type, state),
    KEY ix_user_mfa_factors_pending (pending_expires_at),
    CONSTRAINT fk_user_mfa_factors_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT ck_user_mfa_factors_type CHECK (type IN ('totp')),
    CONSTRAINT ck_user_mfa_factors_pending CHECK ((confirmed_at IS NULL) = (pending_expires_at IS NOT NULL))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- Recovery codes, stored as hashes (80 random bits each).
CREATE TABLE user_recovery_codes (
    user_id    BIGINT      NOT NULL,
    -- SHA-256 of the normalized code (16 base32 characters).
    code_hash  BINARY(32)  NOT NULL,
    created_at DATETIME(6) NOT NULL,
    -- Each code works once.
    used_at    DATETIME(6) NULL,
    PRIMARY KEY (user_id, code_hash),
    CONSTRAINT fk_user_recovery_codes_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- A login challenge proves only the password: the cookie holds a random token, this table
-- its SHA-256.
CREATE TABLE mfa_challenges (
    -- SHA-256 of the challenge token in the __Host-triagex_mfa cookie.
    id         BINARY(32)  NOT NULL,
    user_id    BIGINT      NOT NULL,
    created_at DATETIME(6) NOT NULL,
    expires_at DATETIME(6) NOT NULL,
    -- Wrong codes so far; the fifth deletes the challenge.
    attempts   INT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    KEY ix_mfa_challenges_user (user_id),
    KEY ix_mfa_challenges_expires (expires_at),
    CONSTRAINT fk_mfa_challenges_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- OIDC single sign-on. An identity is the pair (issuer, subject) of the identity provider;
-- a person has at most one per issuer. group_names is the groups claim of the last login,
-- kept so that deleting a group mapping can take the roles it gave away at once, without
-- waiting for the next login (a new mapping only applies at the next login, with fresh
-- claims).
CREATE TABLE user_identities (
    id            BIGINT       NOT NULL AUTO_INCREMENT,
    user_id       BIGINT       NOT NULL,
    issuer        VARCHAR(255) NOT NULL COLLATE utf8mb4_bin,
    subject       VARCHAR(255) NOT NULL COLLATE utf8mb4_bin,
    -- The groups claim of the last login (JSON array of strings, bounded by the server).
    group_names   JSON         NOT NULL,
    created_at    DATETIME(6)  NOT NULL,
    -- The user who linked the identity beforehand; NULL when created at login.
    created_by    BIGINT       NULL,
    last_login_at DATETIME(6)  NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_user_identities_subject (issuer, subject),
    UNIQUE KEY uq_user_identities_user (user_id, issuer),
    CONSTRAINT fk_user_identities_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- A login in progress: the browser's __Host-triagex_oidc cookie holds a random token, this
-- table its SHA-256 together with the state, the nonce and the PKCE verifier. The row is
-- deleted when the callback uses it.
CREATE TABLE oidc_logins (
    -- SHA-256 of the token in the __Host-triagex_oidc cookie.
    id            BINARY(32)   NOT NULL,
    state         VARCHAR(64)  NOT NULL,
    nonce         VARCHAR(64)  NOT NULL,
    code_verifier VARCHAR(128) NOT NULL,
    -- Where the browser goes after the login: a path of the web UI.
    return_path   VARCHAR(512) NOT NULL,
    created_at    DATETIME(6)  NOT NULL,
    expires_at    DATETIME(6)  NOT NULL,
    PRIMARY KEY (id),
    KEY ix_oidc_logins_expires (expires_at)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- -----------------------------------------------------------------------------
-- Catalog: products, assets, versions and tags
-- -----------------------------------------------------------------------------
-- Teams own products, products consist of typed assets (the scan targets), and assets have
-- versions (branches, tags, releases).

CREATE TABLE products (
    id                   BIGINT          NOT NULL AUTO_INCREMENT,
    team_id              BIGINT          NOT NULL,
    -- Product hierarchy: schema-ready, not exposed by the API yet.
    parent_product_id    BIGINT          NULL,
    -- Globally unique: CI pipelines address products by slug when uploading scans.
    slug                 VARCHAR(64)     NOT NULL COLLATE utf8mb4_bin,
    name                 VARCHAR(128)    NOT NULL,
    description          VARCHAR(2000)   NOT NULL DEFAULT '',
    criticality          VARCHAR(16)     NOT NULL,
    -- Imports may create assets of a product; products can opt out.
    auto_create_assets   BOOLEAN         NOT NULL DEFAULT TRUE,
    -- Bytes of stored reports and attachments; NULL: the instance default
    -- (import.product_quota). Set only by catalog.manage holders with a global scope.
    report_quota         BIGINT          NULL,
    -- Days without a scan after which versions are archived; NULL: the instance setting
    -- (instance_settings 'catalog.version_archiving'); 0: never.
    archive_branch_days  SMALLINT        NULL,
    archive_release_days SMALLINT        NULL,
    archived_at          DATETIME(6)     NULL,
    created_at           DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at           DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_products_slug (slug),
    UNIQUE KEY uq_products_team_name (team_id, name),
    -- Keyset pagination of the product list across teams.
    KEY ix_products_name (name, id),
    KEY ix_products_parent (parent_product_id),
    CONSTRAINT fk_products_team FOREIGN KEY (team_id) REFERENCES teams (id) ON DELETE RESTRICT,
    CONSTRAINT fk_products_parent FOREIGN KEY (parent_product_id) REFERENCES products (id) ON DELETE RESTRICT,
    CONSTRAINT ck_products_criticality CHECK (criticality IN ('critical', 'high', 'medium', 'low')),
    CONSTRAINT ck_products_report_quota CHECK (report_quota IS NULL OR report_quota > 0),
    CONSTRAINT ck_products_archive_branch_days CHECK (archive_branch_days BETWEEN 0 AND 3650),
    CONSTRAINT ck_products_archive_release_days CHECK (archive_release_days BETWEEN 0 AND 3650)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

CREATE TABLE assets (
    id                 BIGINT          NOT NULL AUTO_INCREMENT,
    product_id         BIGINT          NOT NULL,
    type               VARCHAR(32)     NOT NULL,
    name               VARCHAR(255)    NOT NULL,
    -- Normalized scan target identity (repository URL, image reference, origin, ...),
    -- see internal/catalog/identity.go. Imports resolve assets by it. Binary
    -- collation: the application decides what is equal, the database compares exactly.
    identity_key       VARCHAR(512)    NOT NULL COLLATE utf8mb4_bin,
    environment        VARCHAR(16)     NOT NULL DEFAULT 'none',
    exposure           VARCHAR(16)     NOT NULL DEFAULT 'unknown',
    criticality        VARCHAR(16)     NOT NULL DEFAULT 'inherit',
    -- Version used by dashboards. Nullable only because the asset row must exist
    -- before its first version; the application always sets it in the same transaction.
    default_version_id BIGINT          NULL,
    archived_at        DATETIME(6)     NULL,
    created_at         DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at         DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_assets_identity (product_id, type, identity_key),
    KEY ix_assets_product_name (product_id, name, id),
    KEY ix_assets_name (name, id),
    KEY fk_assets_default_version (default_version_id),
    CONSTRAINT fk_assets_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE RESTRICT,
    CONSTRAINT ck_assets_type CHECK (type IN ('repository', 'container_image', 'web_application', 'host',
                                              'cloud_account', 'kubernetes_cluster', 'package', 'other')),
    CONSTRAINT ck_assets_environment CHECK (environment IN ('production', 'staging', 'development', 'test', 'none')),
    CONSTRAINT ck_assets_exposure CHECK (exposure IN ('internet_facing', 'internal', 'isolated', 'unknown')),
    CONSTRAINT ck_assets_criticality CHECK (criticality IN ('inherit', 'critical', 'high', 'medium', 'low'))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- A periodic job archives stale active versions: those whose last scan (or creation, when
-- never scanned) is older than the threshold of their kind.
CREATE TABLE versions (
    id                     BIGINT          NOT NULL AUTO_INCREMENT,
    asset_id               BIGINT          NOT NULL,
    -- Branch, tag or package version exactly as reported by CI or the scanner
    -- (case-sensitive: "Release" and "release" are different Git branches).
    name                   VARCHAR(255)    NOT NULL COLLATE utf8mb4_bin,
    kind                   VARCHAR(16)     NOT NULL,
    state                  VARCHAR(16)     NOT NULL DEFAULT 'active',
    -- The upload time of the newest scan resolved to the version, kept by the import
    -- under the asset's row lock; the archiving job re-checks it under the same lock.
    last_scan_at           DATETIME(6)     NULL,
    -- Archived by the job, until the state changes again (a new scan reactivates the
    -- version, a person may restore it).
    archived_automatically BOOLEAN         NOT NULL DEFAULT FALSE,
    created_at             DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at             DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_versions_asset_name (asset_id, name),
    CONSTRAINT fk_versions_asset FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE RESTRICT,
    CONSTRAINT ck_versions_kind CHECK (kind IN ('branch', 'release')),
    CONSTRAINT ck_versions_state CHECK (state IN ('active', 'maintained', 'end_of_life', 'archived'))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- An ALTER because the reference is circular: an asset has versions, and one of them is
-- its default.
ALTER TABLE assets
    ADD CONSTRAINT fk_assets_default_version FOREIGN KEY (default_version_id) REFERENCES versions (id) ON DELETE RESTRICT;

-- A managed catalog of the instance's tags, applied to products and assets. A tag is a key
-- or a key:value pair of lowercase ASCII letters, digits, '-', '_' and '.'; its name ("key"
-- or "key:value") is unique and is what filters and saved filters refer to. An asset's
-- effective tags are its own and its product's.
--
-- Applied tags are configuration of their subject: they go with a deleted product or asset
-- (CASCADE). Deleting a tag removes it from its subjects first, in the same transaction, so
-- that the audit event can count them; the tag key restricts.
CREATE TABLE tags (
    id          BIGINT       NOT NULL AUTO_INCREMENT,
    tag_key     VARCHAR(64)  NOT NULL,
    -- '' for a tag without a value.
    tag_value   VARCHAR(64)  NOT NULL DEFAULT '',
    name        VARCHAR(129) AS (IF(tag_value = '', tag_key, CONCAT(tag_key, ':', tag_value))) STORED NOT NULL,
    description VARCHAR(500) NOT NULL DEFAULT '',
    created_by  BIGINT       NULL,
    updated_by  BIGINT       NULL,
    created_at  DATETIME(6)  NOT NULL,
    updated_at  DATETIME(6)  NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_tags_name (name),
    CONSTRAINT ck_tags_key CHECK (REGEXP_LIKE(tag_key, '^[a-z0-9._-]{1,64}$', 'c')),
    CONSTRAINT ck_tags_value CHECK (tag_value = '' OR REGEXP_LIKE(tag_value, '^[a-z0-9._-]{1,64}$', 'c')),
    CONSTRAINT fk_tags_created_by FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT fk_tags_updated_by FOREIGN KEY (updated_by) REFERENCES users (id) ON DELETE RESTRICT
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

CREATE TABLE product_tags (
    product_id BIGINT NOT NULL,
    tag_id     BIGINT NOT NULL,
    PRIMARY KEY (product_id, tag_id),
    -- The tag filters of lists and dashboards start from the tag.
    KEY ix_product_tags_tag (tag_id, product_id),
    CONSTRAINT fk_product_tags_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE CASCADE,
    CONSTRAINT fk_product_tags_tag FOREIGN KEY (tag_id) REFERENCES tags (id) ON DELETE RESTRICT
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

CREATE TABLE asset_tags (
    asset_id BIGINT NOT NULL,
    tag_id   BIGINT NOT NULL,
    PRIMARY KEY (asset_id, tag_id),
    KEY ix_asset_tags_tag (tag_id, asset_id),
    CONSTRAINT fk_asset_tags_asset FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE CASCADE,
    CONSTRAINT fk_asset_tags_tag FOREIGN KEY (tag_id) REFERENCES tags (id) ON DELETE RESTRICT
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- -----------------------------------------------------------------------------
-- Role assignments
-- -----------------------------------------------------------------------------
-- See roles.md.

-- An assignment grants a user one role in one scope: the whole instance, a team (with all
-- its products) or a single product. A user's permissions are the union of all of their
-- assignments.
CREATE TABLE role_assignments (
    id         BIGINT          NOT NULL AUTO_INCREMENT,
    user_id    BIGINT          NOT NULL,
    role       VARCHAR(32)     NOT NULL,
    -- "global", "team" or "product"; exactly the matching ID column is set.
    scope_type VARCHAR(16)     NOT NULL,
    team_id    BIGINT          NULL,
    product_id BIGINT          NULL,
    -- NULLs never collide in a unique key, so uniqueness uses this column instead
    -- (0 for the global scope).
    scope_id   BIGINT          AS (COALESCE(team_id, product_id, 0)) STORED NOT NULL,
    -- manual: granted in the UI, API or CLI; oidc: synchronized from group mappings at
    -- every SSO login, which never touches manual ones.
    source     VARCHAR(16)     NOT NULL DEFAULT 'manual',
    created_at DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    -- The user who granted the assignment; NULL for the CLI. No foreign key, like
    -- the audit log: the information must outlive the granting user.
    created_by BIGINT          NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_role_assignments (user_id, role, scope_type, scope_id),
    KEY ix_role_assignments_role (role, user_id),
    KEY ix_role_assignments_team (team_id),
    KEY ix_role_assignments_product (product_id),
    KEY ix_role_assignments_source (user_id, source),
    -- Users are never deleted (only disabled); the cascade only keeps the schema honest.
    CONSTRAINT fk_role_assignments_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    -- Deleting a team or product removes its assignments explicitly in the same
    -- transaction, so the deletion is audited.
    CONSTRAINT fk_role_assignments_team FOREIGN KEY (team_id) REFERENCES teams (id) ON DELETE RESTRICT,
    CONSTRAINT fk_role_assignments_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE RESTRICT,
    -- service_account and service_account_reader are the machine roles.
    CONSTRAINT ck_role_assignments_role CHECK (role IN ('instance_admin', 'security_lead', 'security_analyst',
                                                        'security_auditor', 'security_champion', 'security_tester',
                                                        'team_owner', 'team_member', 'team_viewer', 'service_account',
                                                        'service_account_reader')),
    CONSTRAINT ck_role_assignments_scope CHECK (
        (scope_type = 'global' AND team_id IS NULL AND product_id IS NULL)
            OR (scope_type = 'team' AND team_id IS NOT NULL AND product_id IS NULL)
            OR (scope_type = 'product' AND product_id IS NOT NULL AND team_id IS NULL)),
    CONSTRAINT ck_role_assignments_source CHECK (source IN ('manual', 'oidc'))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- The roles that members of an identity provider's group get at login. Mappings cannot name
-- instance_admin or machine roles.
CREATE TABLE oidc_group_mappings (
    id          BIGINT       NOT NULL AUTO_INCREMENT,
    -- A value of the groups claim, compared exactly.
    group_name  VARCHAR(255) NOT NULL COLLATE utf8mb4_bin,
    role        VARCHAR(32)  NOT NULL,
    scope_type  VARCHAR(16)  NOT NULL,
    team_id     BIGINT       NULL,
    product_id  BIGINT       NULL,
    scope_id    BIGINT AS (COALESCE(team_id, product_id, 0)) STORED NOT NULL,
    created_at  DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    created_by  BIGINT       NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_oidc_group_mappings (group_name, role, scope_type, scope_id),
    KEY ix_oidc_group_mappings_team (team_id),
    KEY ix_oidc_group_mappings_product (product_id),
    -- Like role assignments: deleting a team or product removes its mappings
    -- explicitly, in the same audited transaction.
    CONSTRAINT fk_oidc_group_mappings_team FOREIGN KEY (team_id) REFERENCES teams (id) ON DELETE RESTRICT,
    CONSTRAINT fk_oidc_group_mappings_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE RESTRICT,
    CONSTRAINT ck_oidc_group_mappings_role CHECK (role IN ('security_lead', 'security_analyst', 'security_auditor',
                                                          'security_champion', 'security_tester', 'team_owner',
                                                          'team_member', 'team_viewer')),
    CONSTRAINT ck_oidc_group_mappings_scope CHECK (
        (scope_type = 'global' AND team_id IS NULL AND product_id IS NULL)
            OR (scope_type = 'team' AND team_id IS NOT NULL AND product_id IS NULL)
            OR (scope_type = 'product' AND team_id IS NULL AND product_id IS NOT NULL))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- -----------------------------------------------------------------------------
-- Audit log
-- -----------------------------------------------------------------------------
-- The audit log is a hash chain: every event carries its position (seq), the key that
-- sealed it and HMAC-SHA256(key, previous hash || event). The chain head is a row of
-- audit_state, locked FOR UPDATE by every writer, so the order of the chain is the order of
-- the commits.

CREATE TABLE audit_events (
    id            BIGINT          NOT NULL AUTO_INCREMENT,
    -- Position in the chain: gap-free, unlike the auto-increment ID.
    seq           BIGINT          NOT NULL,
    -- The key of audit.keys_file that sealed the event.
    key_id        VARCHAR(32)     NOT NULL,
    hash          BINARY(32)      NOT NULL,
    occurred_at   DATETIME(6)     NOT NULL,
    -- Dotted event name, e.g. "auth.login".
    action        VARCHAR(64)     NOT NULL,
    -- "success", "failure" or "denied".
    outcome       VARCHAR(16)     NOT NULL,
    -- No foreign keys: audit events must outlive the users and objects they refer to.
    actor_user_id BIGINT          NULL,
    -- Snapshot of the actor's name (or the attempted username of a failed login).
    actor_name    VARCHAR(64)     NOT NULL DEFAULT '',
    -- The API token that authenticated the actor, if any.
    token_id      BIGINT          NULL,
    target_type   VARCHAR(32)     NOT NULL DEFAULT '',
    target_id     VARCHAR(64)     NOT NULL DEFAULT '',
    client_ip     VARCHAR(45)     NOT NULL DEFAULT '',
    request_id    VARCHAR(64)     NOT NULL DEFAULT '',
    -- Action-specific data; an empty object when there is none.
    details       JSON            NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_audit_events_seq (seq),
    KEY ix_audit_events_occurred (occurred_at),
    KEY ix_audit_events_actor (actor_user_id, occurred_at),
    KEY ix_audit_events_action (action, occurred_at),
    -- The history of one object.
    KEY ix_audit_events_target (target_type, target_id, occurred_at)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- Single rows of the audit machinery: 'head' is the last sealed event (seq 0 and no
-- hash before the first), 'forwarded' the last event written to the application log.
CREATE TABLE audit_state (
    name VARCHAR(16) NOT NULL,
    seq  BIGINT      NOT NULL,
    hash BINARY(32)  NULL,
    PRIMARY KEY (name),
    CONSTRAINT ck_audit_state_name CHECK (name IN ('head', 'forwarded'))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

INSERT INTO audit_state (name, seq, hash) VALUES ('head', 0, NULL), ('forwarded', 0, NULL);

-- -----------------------------------------------------------------------------
-- Scans
-- -----------------------------------------------------------------------------
-- One uploaded report and its processing. Manual findings are written by scans of format
-- manual without a report.
CREATE TABLE scans (
    id                     BIGINT          NOT NULL AUTO_INCREMENT,
    -- A product with scans is not empty.
    product_id             BIGINT          NOT NULL,
    -- The scan's target when it has exactly one, NULL while the scan is not processed
    -- and for scans with several (scan_targets).
    asset_id               BIGINT          NULL,
    version_id             BIGINT          NULL,
    format                 VARCHAR(32)     NOT NULL,
    -- As given on upload (empty: inferred from the report).
    requested_asset_type   VARCHAR(32)     NOT NULL DEFAULT '',
    requested_asset        VARCHAR(512)    NOT NULL DEFAULT '',
    requested_version      VARCHAR(255)    NOT NULL DEFAULT '' COLLATE utf8mb4_bin,
    requested_version_kind VARCHAR(16)     NOT NULL DEFAULT '',
    -- false for partial scans: nothing is mitigated.
    close_missing          BOOLEAN         NOT NULL DEFAULT TRUE,
    -- superseded: uploaded before a scan of the same scope that was applied first. It is not
    -- applied, because it would reopen what the newer scan mitigated.
    status                 VARCHAR(16)     NOT NULL DEFAULT 'queued',
    -- From the report, once parsed.
    tool_name              VARCHAR(128)    NOT NULL DEFAULT '',
    tool_version           VARCHAR(255)    NOT NULL DEFAULT '',
    -- The stored file (as uploaded, possibly gzip-compressed); the key is generated
    -- by the server. report_deleted_at is set when retention removed the file.
    report_key             VARCHAR(255)    NOT NULL COLLATE utf8mb4_bin,
    report_size            BIGINT          NOT NULL,
    report_sha256          BINARY(32)      NOT NULL,
    report_compressed      BOOLEAN         NOT NULL,
    report_deleted_at      DATETIME(6)     NULL,
    -- Whether the stored report contains results that are secrets, skipped ones
    -- included. NULL while unknown: the scan is not processed yet, or processing failed
    -- before the whole report was read. Reports that contain secrets, and reports whose
    -- content is unknown, can be downloaded only with scan.report.read_sensitive;
    -- reports with secrets are deleted after import.secret_report_retention, even the
    -- last applied report of a scan scope.
    contains_secrets       BOOLEAN         NULL,
    -- Which retention deleted the report.
    report_deleted_reason  VARCHAR(32)     NULL,
    -- The uploader; no foreign key, like the audit log (service accounts can be
    -- deleted, the scan history stays).
    uploaded_by            BIGINT          NULL,
    uploader_name          VARCHAR(64)     NOT NULL,
    -- The API token it was uploaded with; the name stays when the token is deleted.
    token_id               BIGINT          NULL,
    token_name             VARCHAR(128)    NOT NULL DEFAULT '',
    uploaded_at            DATETIME(6)     NOT NULL,
    started_at             DATETIME(6)     NULL,
    finished_at            DATETIME(6)     NULL,
    -- Why processing failed: a stable code and a message without report content.
    error_code             VARCHAR(64)     NOT NULL DEFAULT '',
    error_message          VARCHAR(1000)   NOT NULL DEFAULT '',
    -- Counts of the processed report (findings per severity, skipped results, tools).
    stats                  JSON            NOT NULL,
    -- Occurrences the scan would have mitigated, when it was held; 0 otherwise.
    mitigations_held       INT             NOT NULL DEFAULT 0,
    -- The state of the scan's held mitigations as a whole (held_mitigations). NULL:
    -- nothing held. held → confirmed | discarded (by a person) | void (by a newer scan).
    held_status            VARCHAR(16)     NULL,
    -- The person who confirmed or discarded; no foreign key, like uploaded_by.
    held_resolved_by       BIGINT          NULL,
    held_resolved_at       DATETIME(6)     NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_scans_report_key (report_key),
    -- Lists: newest first, overall and per product.
    KEY ix_scans_uploaded (uploaded_at, id),
    KEY ix_scans_product_uploaded (product_id, uploaded_at, id),
    KEY ix_scans_asset (asset_id),
    KEY ix_scans_version (version_id),
    -- Report retention: reports that are not deleted yet and
    -- older than the retention period, and the shorter one of reports with secrets.
    KEY ix_scans_report_retention (report_deleted_at, uploaded_at),
    KEY ix_scans_secret_retention (contains_secrets, report_deleted_at, uploaded_at),
    -- Held scans of the caller's products (the inbox).
    KEY ix_scans_held (held_status, product_id, uploaded_at, id),
    -- Storage usage of a product: an index-only range over its stored reports.
    KEY ix_scans_product_storage (product_id, report_deleted_at, report_size),
    -- Queued and processing scans of a product.
    KEY ix_scans_product_status (product_id, status),
    CONSTRAINT fk_scans_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE RESTRICT,
    CONSTRAINT fk_scans_asset FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE RESTRICT,
    CONSTRAINT fk_scans_version FOREIGN KEY (version_id) REFERENCES versions (id) ON DELETE RESTRICT,
    CONSTRAINT ck_scans_status CHECK (status IN ('queued', 'processing', 'succeeded', 'failed', 'superseded')),
    CONSTRAINT ck_scans_report_deleted_reason CHECK (report_deleted_reason IN ('retention', 'secret_retention')),
    CONSTRAINT ck_scans_held_status CHECK (held_status IN ('held', 'confirmed', 'discarded', 'void')),
    CONSTRAINT ck_scans_mitigations_held CHECK (mitigations_held >= 0 AND (held_status IS NULL) = (mitigations_held = 0)),
    CONSTRAINT ck_scans_held_resolution CHECK (
        (held_status IN ('confirmed', 'discarded')) = (held_resolved_by IS NOT NULL)
            AND (held_status IN ('confirmed', 'discarded', 'void')) = (held_resolved_at IS NOT NULL))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- The versions a processed scan was applied to, one row each: a Nessus report covers many
-- hosts, a ZAP or Burp report several web applications.
CREATE TABLE scan_targets (
    scan_id    BIGINT      NOT NULL,
    version_id BIGINT      NOT NULL,
    asset_id   BIGINT      NOT NULL,
    -- applied: the findings of the target were applied; superseded: a later scan of
    -- one of its scopes was applied first, and the target was left unchanged.
    status     VARCHAR(16) NOT NULL,
    -- Findings of the report for this target, and what applying them changed
    -- (finding.Counts; NULL when superseded).
    findings   INT         NOT NULL,
    changes    JSON        NULL,
    -- Whether findings missing from the report were mitigated for this target: the
    -- scan's close_missing, false for a target whose credentialed checks failed
    -- (such a target is imported as a partial scan).
    close_missing BOOLEAN  NOT NULL,
    PRIMARY KEY (scan_id, version_id),
    -- Scans of a version or asset, newest first (scan lists filtered by them).
    KEY ix_scan_targets_version (version_id, scan_id),
    KEY ix_scan_targets_asset (asset_id, scan_id),
    CONSTRAINT fk_scan_targets_scan FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE RESTRICT,
    CONSTRAINT fk_scan_targets_version FOREIGN KEY (version_id) REFERENCES versions (id) ON DELETE RESTRICT,
    CONSTRAINT fk_scan_targets_asset FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE RESTRICT,
    CONSTRAINT ck_scan_targets_status CHECK (status IN ('applied', 'superseded'))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- The last applied scan per scope. A scan uploaded before the last applied scan of
-- one of its scopes is superseded instead of applied (out-of-order protection).
CREATE TABLE scan_scopes (
    id               BIGINT          NOT NULL AUTO_INCREMENT,
    version_id       BIGINT          NOT NULL,
    format           VARCHAR(32)     NOT NULL,
    -- Exact tool name as reported ("Trivy", a SARIF driver name).
    tool             VARCHAR(128)    NOT NULL COLLATE utf8mb4_bin,
    last_scan_id     BIGINT          NOT NULL,
    last_uploaded_at DATETIME(6)     NOT NULL,
    updated_at       DATETIME(6)     NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_scan_scopes (version_id, format, tool),
    KEY ix_scan_scopes_last_scan (last_scan_id),
    CONSTRAINT fk_scan_scopes_version FOREIGN KEY (version_id) REFERENCES versions (id) ON DELETE RESTRICT,
    CONSTRAINT fk_scan_scopes_last_scan FOREIGN KEY (last_scan_id) REFERENCES scans (id) ON DELETE RESTRICT
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- Concurrent uploads per account: an upload holds a slot from its authorization until its
-- scan is recorded or it fails. Slots expire (a crashed server cannot release them);
-- expired ones are ignored and removed by the next upload of the account.
CREATE TABLE upload_slots (
    id         BIGINT      NOT NULL AUTO_INCREMENT,
    -- The uploading user or service account.
    account_id BIGINT      NOT NULL,
    expires_at DATETIME(6) NOT NULL,
    PRIMARY KEY (id),
    KEY ix_upload_slots_account (account_id, expires_at),
    CONSTRAINT fk_upload_slots_account FOREIGN KEY (account_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- -----------------------------------------------------------------------------
-- Findings and their triage
-- -----------------------------------------------------------------------------
-- A finding is one issue of one asset. Each tool (more exactly: each fingerprint) that
-- reports it is a source; correlated tools share a finding. An occurrence is a finding in
-- one version, open or mitigated. occurrence_sources records which source currently reports
-- the occurrence, per scan scope (version, format, tool), so that a scan only mitigates
-- what its own scope reported before. Imports never delete findings: they keep the triage
-- decisions.
--
-- Detection status (occurrences.status) is written by imports only; the triage state is
-- written by people (and the expiry of risk acceptances) only. A decision applies to all
-- versions of a finding or to some: findings.triage_state / decision_id are the all-versions
-- decision in effect (the default of occurrences created later), occurrences.triage_state /
-- decision_id the decision in effect per version.

-- The list is filtered by product and sorted by severity or time at 5 million findings, so
-- the columns it needs live here. The counts, mitigated_at and fix_state are a cache of the
-- occurrences, maintained in the same transaction as the occurrence changes
-- (RecountFindings; `triagex findings verify` checks them).
--
-- Findings store the days of their SLA, not the date: the due date is a generated column of
-- first_seen_at, which imports only move earlier, so it stays right without code on that
-- path. The days are written by imports, severity overrides and the sla.recompute job
-- (policy, criticality and version state changes).
--
-- The FULLTEXT index allows neither instant nor in-place column changes: a new column copies
-- the table with writes blocked, about 40 minutes at 5 million findings. That is why
-- finding_intel, finding_risk and manual_findings are tables of their own.
CREATE TABLE findings (
    id                            BIGINT          NOT NULL AUTO_INCREMENT,
    -- Denormalized from the asset (assets never change product).
    product_id                    BIGINT          NOT NULL,
    asset_id                      BIGINT          NOT NULL,
    -- SHA-256 of the correlation key (vulnerability ID + package, shared across tools)
    -- or, for findings that are not correlated, of the fingerprint of their first source.
    dedup_key                     BINARY(32)      NOT NULL,
    kind                          VARCHAR(16)     NOT NULL,
    -- Copied from the source that reported the finding last.
    title                         VARCHAR(512)    NOT NULL,
    rule_id                       VARCHAR(255)    NOT NULL DEFAULT '',
    -- Canonical vulnerability ID (the CVE when there is one) and package key of
    -- correlated vulnerabilities; empty otherwise.
    vulnerability_id              VARCHAR(255)    NOT NULL DEFAULT '' COLLATE utf8mb4_bin,
    package                       VARCHAR(512)    NOT NULL DEFAULT '' COLLATE utf8mb4_bin,
    -- Resolved from the sources: the only one based on a CVSS score, else the highest.
    severity                      VARCHAR(16)     NOT NULL,
    severity_source               VARCHAR(16)     NOT NULL,
    severity_override             VARCHAR(16)     NULL,
    severity_override_reason      VARCHAR(4000)   NOT NULL DEFAULT '',
    severity_override_by          BIGINT          NULL,
    severity_override_at          DATETIME(6)     NULL,
    severity_override_approved_by BIGINT          NULL,
    -- The severity lists, filters and sorting use: the override, else the resolved one.
    effective_severity            VARCHAR(16)     AS (COALESCE(severity_override, severity)) STORED NOT NULL,
    -- The effective severity as a number, for sorting and keysets.
    severity_rank                 TINYINT         AS (CASE effective_severity
                                                          WHEN 'critical' THEN 5
                                                          WHEN 'high' THEN 4
                                                          WHEN 'medium' THEN 3
                                                          WHEN 'low' THEN 2
                                                          WHEN 'info' THEN 1
                                                          ELSE 0 END) STORED NOT NULL,
    -- Versions the finding was found in, and those in which it is open.
    occurrence_count              INT             NOT NULL DEFAULT 0,
    open_count                    INT             NOT NULL DEFAULT 0,
    triage_state                  VARCHAR(20)     NOT NULL DEFAULT 'new',
    decision_id                   BIGINT          NULL,
    -- Occurrences that are open and new or confirmed: what still needs work.
    active_count                  INT             NOT NULL DEFAULT 0,
    -- Days of the SLA under the policy in force when last computed; NULL: no SLA.
    sla_days                      INT             NULL,
    -- warning_days of that policy: within them before the due date, the finding is due soon.
    sla_warning_days              INT             NOT NULL DEFAULT 0,
    -- End of the grace period after the last risk acceptance ended.
    sla_grace_until               DATETIME(6)     NULL,
    sla_due_at                    DATETIME(6)     AS (IF(sla_days IS NULL, NULL,
                                                         GREATEST(first_seen_at + INTERVAL sla_days DAY,
                                                                  COALESCE(sla_grace_until, first_seen_at)))) STORED,
    -- Active occurrences (open, new or confirmed) on versions that count (active or
    -- maintained; asset, product and team not archived): the findings that the SLA and
    -- dashboards count.
    counted_active_count          INT             NOT NULL DEFAULT 0,
    -- When the last occurrence was mitigated, while none is open: the "mitigated in the
    -- last 7/30 days" numbers and the list filter mitigated_from.
    mitigated_at                  DATETIME(6)     NULL,
    assignee_id                   BIGINT          NULL,
    -- Incremented by every triage change (decision, severity override, assignee) for
    -- optimistic concurrency.
    triage_revision               INT             NOT NULL DEFAULT 0,
    -- The pending proposal of the finding: at most one (guarded by the finding's row lock).
    pending_proposal_id           BIGINT          NULL,
    -- scanner for imported findings, manual for findings entered by hand. No CHECK: the
    -- application keeps the values, and `triagex findings verify` checks them.
    source_type                   VARCHAR(16)     NOT NULL DEFAULT 'scanner',
    first_seen_at                 DATETIME(6)     NOT NULL,
    last_seen_at                  DATETIME(6)     NOT NULL,
    created_at                    DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at                    DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    -- Over the active occurrences (open, new or confirmed): available > none > unknown.
    fix_state                     VARCHAR(16)     NOT NULL DEFAULT 'unknown',
    PRIMARY KEY (id),
    UNIQUE KEY uq_findings_dedup (asset_id, dedup_key),
    KEY ix_findings_asset (asset_id, id),
    KEY ix_findings_vulnerability (vulnerability_id),
    -- Lists of some products (team and product scopes), per sort key.
    KEY ix_findings_product_id (product_id, id),
    KEY ix_findings_product_severity (product_id, severity_rank, id),
    KEY ix_findings_product_last_seen (product_id, last_seen_at, id),
    KEY ix_findings_product_first_seen (product_id, first_seen_at, id),
    -- Lists of all products (global scope), per sort key; the ID order is the primary key.
    KEY ix_findings_severity (severity_rank, id),
    KEY ix_findings_last_seen (last_seen_at, id),
    KEY ix_findings_first_seen (first_seen_at, id),
    KEY fk_findings_severity_override_by (severity_override_by),
    -- "Assigned to me" and "unassigned", in the default sort (severity, then ID).
    KEY ix_findings_assignee (assignee_id, severity_rank, id),
    KEY ix_findings_decision (decision_id),
    KEY fk_findings_severity_override_approved_by (severity_override_approved_by),
    KEY fk_findings_pending_proposal (pending_proposal_id),
    -- SLA filters and the due-date sort: of some products (also the SLA compliance of the
    -- dashboards), and of all.
    KEY ix_findings_product_sla_due (product_id, sla_due_at, id),
    KEY ix_findings_sla_due (sla_due_at, id),
    KEY ix_findings_product_mitigated (product_id, mitigated_at, id),
    KEY ix_findings_mitigated (mitigated_at, id),
    -- Search in titles (q).
    FULLTEXT KEY ft_findings_title (title),
    CONSTRAINT fk_findings_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE RESTRICT,
    CONSTRAINT fk_findings_asset FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE RESTRICT,
    CONSTRAINT fk_findings_assignee FOREIGN KEY (assignee_id) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT fk_findings_severity_override_by FOREIGN KEY (severity_override_by) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT fk_findings_severity_override_approved_by FOREIGN KEY (severity_override_approved_by) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT ck_findings_kind CHECK (kind IN ('vulnerability', 'weakness', 'misconfiguration', 'secret', 'license')),
    CONSTRAINT ck_findings_severity CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')),
    CONSTRAINT ck_findings_severity_source CHECK (severity_source IN ('parser', 'cvss')),
    CONSTRAINT ck_findings_severity_override CHECK (severity_override IS NULL OR
                                                    severity_override IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')),
    CONSTRAINT ck_findings_triage_state CHECK (triage_state IN ('new', 'confirmed', 'false_positive', 'risk_accepted', 'not_applicable', 'duplicate')),
    CONSTRAINT ck_findings_counts CHECK (open_count >= 0 AND open_count <= occurrence_count),
    CONSTRAINT ck_findings_active_count CHECK (active_count >= 0 AND active_count <= open_count),
    CONSTRAINT ck_findings_counted_active_count CHECK (counted_active_count >= 0 AND counted_active_count <= active_count),
    CONSTRAINT ck_findings_sla_days CHECK (sla_days IS NULL OR sla_days BETWEEN 1 AND 3650),
    CONSTRAINT ck_findings_sla_warning_days CHECK (sla_warning_days BETWEEN 0 AND 90),
    CONSTRAINT ck_findings_fix_state CHECK (fix_state IN ('available', 'none', 'unknown'))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- Decisions are kept: the only change to a row is that it ends (triggers.go).
CREATE TABLE triage_decisions (
    id              BIGINT          NOT NULL AUTO_INCREMENT,
    finding_id      BIGINT          NOT NULL,
    state           VARCHAR(20)     NOT NULL,
    justification   VARCHAR(4000)   NOT NULL DEFAULT '',
    -- Risk acceptances only.
    expires_at      DATETIME(6)     NULL,
    -- Duplicates only: the original finding.
    duplicate_of_id BIGINT          NULL,
    version_scope   VARCHAR(16)     NOT NULL,
    decided_by      BIGINT          NOT NULL,
    -- Set by the approval of a proposal.
    approved_by     BIGINT          NULL,
    proposal_id     BIGINT          NULL,
    created_at      DATETIME(6)     NOT NULL,
    -- A decision ends when a later one replaces it everywhere or when it expires.
    ended_at        DATETIME(6)     NULL,
    end_reason      VARCHAR(16)     NULL,
    PRIMARY KEY (id),
    KEY ix_triage_decisions_finding (finding_id, id),
    -- The expiry job: open risk acceptances by expiry time.
    KEY ix_triage_decisions_expiry (ended_at, expires_at),
    KEY ix_triage_decisions_duplicate_of (duplicate_of_id),
    KEY fk_triage_decisions_decided_by (decided_by),
    KEY fk_triage_decisions_approved_by (approved_by),
    KEY fk_triage_decisions_proposal (proposal_id),
    CONSTRAINT fk_triage_decisions_finding FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE RESTRICT,
    CONSTRAINT fk_triage_decisions_duplicate_of FOREIGN KEY (duplicate_of_id) REFERENCES findings (id) ON DELETE RESTRICT,
    -- People are never deleted (user accounts are disabled instead).
    CONSTRAINT fk_triage_decisions_decided_by FOREIGN KEY (decided_by) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT fk_triage_decisions_approved_by FOREIGN KEY (approved_by) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT ck_triage_decisions_state CHECK (state IN ('confirmed', 'false_positive', 'risk_accepted', 'not_applicable', 'duplicate')),
    CONSTRAINT ck_triage_decisions_scope CHECK (version_scope IN ('all', 'versions')),
    CONSTRAINT ck_triage_decisions_expiry CHECK ((state = 'risk_accepted') = (expires_at IS NOT NULL)),
    CONSTRAINT ck_triage_decisions_duplicate CHECK ((state = 'duplicate') = (duplicate_of_id IS NOT NULL)),
    CONSTRAINT ck_triage_decisions_end CHECK ((ended_at IS NULL) = (end_reason IS NULL) AND
                                              end_reason IN ('replaced', 'expired'))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- The versions a version-scoped decision was applied to (kept as the record, also
-- after later decisions replace it in some of them).
CREATE TABLE triage_decision_versions (
    decision_id BIGINT NOT NULL,
    version_id  BIGINT NOT NULL,
    PRIMARY KEY (decision_id, version_id),
    KEY ix_triage_decision_versions_version (version_id),
    CONSTRAINT fk_triage_decision_versions_decision FOREIGN KEY (decision_id) REFERENCES triage_decisions (id) ON DELETE RESTRICT,
    CONSTRAINT fk_triage_decision_versions_version FOREIGN KEY (version_id) REFERENCES versions (id) ON DELETE RESTRICT
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- Decisions and severity overrides that wait for a second person (four-eyes principle).
CREATE TABLE triage_proposals (
    id                BIGINT        NOT NULL AUTO_INCREMENT,
    finding_id        BIGINT        NOT NULL,
    -- Denormalized for the scope filter of the inbox (findings never change product).
    product_id        BIGINT        NOT NULL,
    kind              VARCHAR(16)   NOT NULL,
    -- kind = decision: the content of the decision (as in triage_decisions).
    state             VARCHAR(20)   NULL,
    justification     VARCHAR(4000) NOT NULL DEFAULT '',
    expires_at        DATETIME(6)   NULL,
    duplicate_of_id   BIGINT        NULL,
    version_scope     VARCHAR(16)   NULL,
    -- kind = severity: the new override; NULL removes the override.
    severity          VARCHAR(16)   NULL,
    proposed_by       BIGINT        NOT NULL,
    created_at        DATETIME(6)   NOT NULL,
    status            VARCHAR(16)   NOT NULL DEFAULT 'pending',
    -- Who approved, rejected or withdrew it; NULL while pending and when superseded.
    resolved_by       BIGINT        NULL,
    resolved_at       DATETIME(6)   NULL,
    -- The reason of a rejection.
    resolution_reason VARCHAR(4000) NOT NULL DEFAULT '',
    -- The decision an approved decision proposal created.
    decision_id       BIGINT        NULL,
    PRIMARY KEY (id),
    KEY ix_triage_proposals_finding (finding_id, id),
    -- "To review": pending proposals of the products in the caller's scope.
    KEY ix_triage_proposals_status (status, product_id, id),
    -- "My proposals".
    KEY ix_triage_proposals_proposer (proposed_by, status, id),
    CONSTRAINT fk_triage_proposals_finding FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE RESTRICT,
    CONSTRAINT fk_triage_proposals_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE RESTRICT,
    CONSTRAINT fk_triage_proposals_duplicate_of FOREIGN KEY (duplicate_of_id) REFERENCES findings (id) ON DELETE RESTRICT,
    CONSTRAINT fk_triage_proposals_proposed_by FOREIGN KEY (proposed_by) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT fk_triage_proposals_resolved_by FOREIGN KEY (resolved_by) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT fk_triage_proposals_decision FOREIGN KEY (decision_id) REFERENCES triage_decisions (id) ON DELETE RESTRICT,
    CONSTRAINT ck_triage_proposals_kind CHECK (
        (kind = 'decision' AND state IN ('confirmed', 'false_positive', 'risk_accepted', 'not_applicable', 'duplicate')
            AND version_scope IN ('all', 'versions') AND severity IS NULL
            AND (state = 'risk_accepted') = (expires_at IS NOT NULL)
            AND (state = 'duplicate') = (duplicate_of_id IS NOT NULL))
        OR (kind = 'severity' AND state IS NULL AND version_scope IS NULL AND expires_at IS NULL
            AND duplicate_of_id IS NULL
            AND (severity IS NULL OR severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')))),
    CONSTRAINT ck_triage_proposals_status CHECK (status IN ('pending', 'approved', 'rejected', 'withdrawn', 'superseded')),
    CONSTRAINT ck_triage_proposals_resolution CHECK ((status = 'pending') = (resolved_at IS NULL) AND
                                                     (status IN ('pending', 'superseded')) = (resolved_by IS NULL) AND
                                                     (decision_id IS NULL OR status = 'approved'))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- ALTERs because the references are circular: decisions and proposals belong to a finding,
-- which names its decision in effect and its pending proposal; a proposal names the
-- decision it became, and that decision the proposal.
ALTER TABLE findings
    ADD CONSTRAINT fk_findings_decision FOREIGN KEY (decision_id) REFERENCES triage_decisions (id) ON DELETE RESTRICT,
    ADD CONSTRAINT fk_findings_pending_proposal FOREIGN KEY (pending_proposal_id) REFERENCES triage_proposals (id) ON DELETE RESTRICT;

ALTER TABLE triage_decisions
    ADD CONSTRAINT fk_triage_decisions_proposal FOREIGN KEY (proposal_id) REFERENCES triage_proposals (id) ON DELETE RESTRICT;

-- The versions of a version-scoped decision proposal.
CREATE TABLE triage_proposal_versions (
    proposal_id BIGINT NOT NULL,
    version_id  BIGINT NOT NULL,
    PRIMARY KEY (proposal_id, version_id),
    KEY ix_triage_proposal_versions_version (version_id),
    CONSTRAINT fk_triage_proposal_versions_proposal FOREIGN KEY (proposal_id) REFERENCES triage_proposals (id) ON DELETE RESTRICT,
    CONSTRAINT fk_triage_proposal_versions_version FOREIGN KEY (version_id) REFERENCES versions (id) ON DELETE RESTRICT
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- One per fingerprint: what one tool reports about a finding, as of its last report.
CREATE TABLE finding_sources (
    id              BIGINT          NOT NULL AUTO_INCREMENT,
    finding_id      BIGINT          NOT NULL,
    -- Denormalized from the finding: fingerprints are unique per asset.
    asset_id        BIGINT          NOT NULL,
    -- SHA-256 of format, tool, kind, rule and location.
    fingerprint     BINARY(32)      NOT NULL,
    format          VARCHAR(32)     NOT NULL,
    tool            VARCHAR(128)    NOT NULL COLLATE utf8mb4_bin,
    kind            VARCHAR(16)     NOT NULL,
    rule_id         VARCHAR(255)    NOT NULL DEFAULT '',
    title           VARCHAR(512)    NOT NULL,
    -- The tool's raw rating and the normalized one.
    tool_severity   VARCHAR(64)     NOT NULL DEFAULT '',
    severity        VARCHAR(16)     NOT NULL,
    severity_source VARCHAR(16)     NOT NULL,
    confidence      VARCHAR(16)     NOT NULL DEFAULT '',
    cvss_version    VARCHAR(8)      NOT NULL DEFAULT '',
    cvss_vector     VARCHAR(256)    NOT NULL DEFAULT '',
    cvss_score      DECIMAL(3, 1)   NULL,
    -- Description, remediation, references, vulnerability IDs, CWEs and location of
    -- the last report; bounded by the parser's field limits.
    details         JSON            NOT NULL,
    first_seen_at   DATETIME(6)     NOT NULL,
    last_seen_at    DATETIME(6)     NOT NULL,
    last_scan_id    BIGINT          NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_finding_sources_fingerprint (asset_id, fingerprint),
    KEY ix_finding_sources_finding (finding_id),
    KEY ix_finding_sources_last_scan (last_scan_id),
    CONSTRAINT fk_finding_sources_finding FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE RESTRICT,
    CONSTRAINT fk_finding_sources_asset FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE RESTRICT,
    CONSTRAINT fk_finding_sources_last_scan FOREIGN KEY (last_scan_id) REFERENCES scans (id) ON DELETE RESTRICT,
    CONSTRAINT ck_finding_sources_kind CHECK (kind IN ('vulnerability', 'weakness', 'misconfiguration', 'secret', 'license')),
    CONSTRAINT ck_finding_sources_severity CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')),
    CONSTRAINT ck_finding_sources_severity_source CHECK (severity_source IN ('parser', 'cvss')),
    CONSTRAINT ck_finding_sources_confidence CHECK (confidence IN ('', 'confirmed', 'high', 'medium', 'low'))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- A finding in one version of its asset.
CREATE TABLE occurrences (
    id                      BIGINT          NOT NULL AUTO_INCREMENT,
    finding_id              BIGINT          NOT NULL,
    version_id              BIGINT          NOT NULL,
    -- open while a source reports it; mitigated when every source stopped reporting it.
    status                  VARCHAR(16)     NOT NULL,
    triage_state            VARCHAR(20)     NOT NULL DEFAULT 'new',
    decision_id             BIGINT          NULL,
    first_seen_at           DATETIME(6)     NOT NULL,
    last_seen_at            DATETIME(6)     NOT NULL,
    -- Set while mitigated; reopened_at is the last time a mitigated occurrence came back.
    mitigated_at            DATETIME(6)     NULL,
    reopened_at             DATETIME(6)     NULL,
    reopen_count            INT             NOT NULL DEFAULT 0,
    first_scan_id           BIGINT          NOT NULL,
    -- The scan that last reported, mitigated or reopened the occurrence.
    last_scan_id            BIGINT          NOT NULL,
    -- The scan that last reopened the occurrence, for "new" quality gate rules (detected
    -- first or reopened by a scan).
    reopened_scan_id        BIGINT          NULL,
    -- The scan whose report mitigated the occurrence last; kept when it reopens.
    mitigated_scan_id       BIGINT          NULL,
    -- Who confirmed the held mitigation; NULL when the scan mitigated it directly.
    mitigation_confirmed_by BIGINT          NULL,
    -- Over the present sources: available > none > unknown.
    fix_state               VARCHAR(16)     NOT NULL DEFAULT 'unknown',
    PRIMARY KEY (id),
    UNIQUE KEY uq_occurrences_finding_version (finding_id, version_id),
    KEY ix_occurrences_first_scan (first_scan_id),
    KEY ix_occurrences_last_scan (last_scan_id),
    KEY ix_occurrences_decision (decision_id),
    KEY ix_occurrences_version_triage (version_id, triage_state),
    KEY ix_occurrences_reopened_scan (reopened_scan_id),
    KEY ix_occurrences_mitigated_scan (mitigated_scan_id, id),
    KEY fk_occurrences_mitigation_confirmed_by (mitigation_confirmed_by),
    -- The remediation views and the branch gate read the active occurrences of versions:
    -- with the triage and fix states in the index, they filter them without reading the
    -- rows, and look up only the findings of occurrences with a fix.
    KEY ix_occurrences_version_status (version_id, status, triage_state, fix_state, finding_id),
    CONSTRAINT fk_occurrences_finding FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE RESTRICT,
    CONSTRAINT fk_occurrences_version FOREIGN KEY (version_id) REFERENCES versions (id) ON DELETE RESTRICT,
    CONSTRAINT fk_occurrences_decision FOREIGN KEY (decision_id) REFERENCES triage_decisions (id) ON DELETE RESTRICT,
    CONSTRAINT fk_occurrences_first_scan FOREIGN KEY (first_scan_id) REFERENCES scans (id) ON DELETE RESTRICT,
    CONSTRAINT fk_occurrences_last_scan FOREIGN KEY (last_scan_id) REFERENCES scans (id) ON DELETE RESTRICT,
    CONSTRAINT fk_occurrences_reopened_scan FOREIGN KEY (reopened_scan_id) REFERENCES scans (id) ON DELETE RESTRICT,
    CONSTRAINT fk_occurrences_mitigated_scan FOREIGN KEY (mitigated_scan_id) REFERENCES scans (id) ON DELETE RESTRICT,
    CONSTRAINT fk_occurrences_mitigation_confirmed_by FOREIGN KEY (mitigation_confirmed_by) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT ck_occurrences_status CHECK (status IN ('open', 'mitigated')),
    CONSTRAINT ck_occurrences_triage_state CHECK (triage_state IN ('new', 'confirmed', 'false_positive', 'risk_accepted', 'not_applicable', 'duplicate')),
    CONSTRAINT ck_occurrences_reopen_count CHECK (reopen_count >= 0),
    CONSTRAINT ck_occurrences_fix_state CHECK (fix_state IN ('available', 'none', 'unknown'))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- Which source reports an occurrence. present is cleared when a scan of the source's
-- scope no longer reports it; the occurrence is mitigated once no source is present.
CREATE TABLE occurrence_sources (
    occurrence_id     BIGINT          NOT NULL,
    source_id         BIGINT          NOT NULL,
    scope_id          BIGINT          NOT NULL,
    present           BOOLEAN         NOT NULL,
    first_seen_at     DATETIME(6)     NOT NULL,
    last_seen_at      DATETIME(6)     NOT NULL,
    last_scan_id      BIGINT          NOT NULL,
    -- What the source last reported for this version:
    -- the installed version, the fixed versions and whether the tool knows a fix.
    installed_version VARCHAR(255)    NOT NULL DEFAULT '',
    -- Canonical form (unique, sorted by bytes, joined with ", "): a grouping key, not
    -- a version order.
    fixed_versions    VARCHAR(1024)   NOT NULL DEFAULT '',
    fix_state         VARCHAR(16)     NOT NULL DEFAULT 'unknown',
    PRIMARY KEY (occurrence_id, source_id),
    -- Closing missing findings: the present sources of a scope not seen by a scan.
    KEY ix_occurrence_sources_scope (scope_id, present, last_scan_id),
    KEY ix_occurrence_sources_source (source_id),
    KEY ix_occurrence_sources_last_scan (last_scan_id),
    CONSTRAINT fk_occurrence_sources_occurrence FOREIGN KEY (occurrence_id) REFERENCES occurrences (id) ON DELETE RESTRICT,
    CONSTRAINT fk_occurrence_sources_source FOREIGN KEY (source_id) REFERENCES finding_sources (id) ON DELETE RESTRICT,
    CONSTRAINT fk_occurrence_sources_scope FOREIGN KEY (scope_id) REFERENCES scan_scopes (id) ON DELETE RESTRICT,
    CONSTRAINT fk_occurrence_sources_last_scan FOREIGN KEY (last_scan_id) REFERENCES scans (id) ON DELETE RESTRICT,
    CONSTRAINT ck_occurrence_sources_fix_state CHECK (fix_state IN ('available', 'none', 'unknown'))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- Hold for unusual mitigations: when a scan would mitigate at least min_percent and
-- min_count of a scope's open occurrences (triage policy, "mitigation_hold"), the source
-- changes of that scope, the sources the scan no longer reported, are stored here instead
-- of being applied. The occurrences stay open until somebody other than the uploader with
-- finding.triage or finding.triage.approve confirms them; a discard drops them. A newer
-- scan of the same scope voids them (it decides).
CREATE TABLE held_mitigations (
    scan_id       BIGINT      NOT NULL,
    occurrence_id BIGINT      NOT NULL,
    source_id     BIGINT      NOT NULL,
    scope_id      BIGINT      NOT NULL,
    -- No other source reported the occurrence when the scan was held: confirming
    -- mitigates it. These are the occurrences listed and counted as held.
    mitigates     BOOLEAN     NOT NULL,
    status        VARCHAR(16) NOT NULL DEFAULT 'held',
    PRIMARY KEY (scan_id, occurrence_id, source_id),
    -- Voiding by a newer scan of the scope.
    KEY ix_held_mitigations_scope (scope_id, status),
    KEY ix_held_mitigations_occurrence (occurrence_id),
    KEY ix_held_mitigations_source (source_id),
    CONSTRAINT fk_held_mitigations_scan FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE RESTRICT,
    CONSTRAINT fk_held_mitigations_occurrence FOREIGN KEY (occurrence_id) REFERENCES occurrences (id) ON DELETE RESTRICT,
    CONSTRAINT fk_held_mitigations_source FOREIGN KEY (source_id) REFERENCES finding_sources (id) ON DELETE RESTRICT,
    CONSTRAINT fk_held_mitigations_scope FOREIGN KEY (scope_id) REFERENCES scan_scopes (id) ON DELETE RESTRICT,
    CONSTRAINT ck_held_mitigations_status CHECK (status IN ('held', 'confirmed', 'discarded', 'void'))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

CREATE TABLE finding_comments (
    id         BIGINT          NOT NULL AUTO_INCREMENT,
    finding_id BIGINT          NOT NULL,
    author_id  BIGINT          NOT NULL,
    -- Plain text; rendered with line breaks and links, never as HTML or Markdown.
    body       TEXT            NOT NULL,
    created_at DATETIME(6)     NOT NULL,
    edited_at  DATETIME(6)     NULL,
    -- Soft delete: the API no longer returns the body.
    deleted_at DATETIME(6)     NULL,
    PRIMARY KEY (id),
    KEY ix_finding_comments_finding (finding_id, id),
    CONSTRAINT fk_finding_comments_finding FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE RESTRICT,
    CONSTRAINT fk_finding_comments_author FOREIGN KEY (author_id) REFERENCES users (id) ON DELETE RESTRICT
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- The history of a finding (not the instance audit log, roles.md note 5). It is digested per
-- UTC day: an audit event with the SHA-256 of the day's rows.
CREATE TABLE finding_events (
    id         BIGINT          NOT NULL AUTO_INCREMENT,
    finding_id BIGINT          NOT NULL,
    -- Set for events of one version (occurrence mitigated / reopened).
    version_id BIGINT          NULL,
    -- NULL for the system (expiry) and imports. No foreign key, like the audit log:
    -- the history must outlive (service) accounts.
    actor_id   BIGINT          NULL,
    type       VARCHAR(40)     NOT NULL,
    details    JSON            NOT NULL,
    created_at DATETIME(6)     NOT NULL,
    PRIMARY KEY (id),
    KEY ix_finding_events_finding (finding_id, id),
    KEY fk_finding_events_version (version_id),
    -- The digest of a day and its verification.
    KEY ix_finding_events_created (created_at, id),
    CONSTRAINT fk_finding_events_finding FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE RESTRICT,
    CONSTRAINT fk_finding_events_version FOREIGN KEY (version_id) REFERENCES versions (id) ON DELETE RESTRICT
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- A policy says per decision type and severity who may apply a decision directly and who
-- only proposes it. There is one instance default (product_id
-- NULL) and at most one policy per product, which replaces the default as a whole.
CREATE TABLE triage_policies (
    id             BIGINT      NOT NULL AUTO_INCREMENT,
    -- NULL for the instance default.
    product_id     BIGINT      NULL,
    -- Carries the unique key: one default (0) and at most one policy per product.
    product_key    BIGINT AS (COALESCE(product_id, 0)) STORED NOT NULL,
    schema_version INT         NOT NULL,
    -- Validated by the application (finding.Policy).
    document       JSON        NOT NULL,
    -- Optimistic concurrency of policy edits.
    revision       INT         NOT NULL DEFAULT 1,
    -- NULL for the default seeded by this migration.
    updated_by     BIGINT      NULL,
    updated_at     DATETIME(6) NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_triage_policies_product (product_key),
    -- The catalog removes the policy of a product it deletes (like its role assignments).
    CONSTRAINT fk_triage_policies_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE RESTRICT,
    CONSTRAINT fk_triage_policies_updated_by FOREIGN KEY (updated_by) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT ck_triage_policies_revision CHECK (revision >= 1)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- The instance default (finding.DefaultPolicy).
INSERT INTO triage_policies (product_id, schema_version, document, updated_at)
VALUES (NULL, 2, JSON_OBJECT(
        'schema_version', 2,
        'rules', JSON_OBJECT(
                'false_positive', JSON_OBJECT('mode', 'approval_required', 'champion_max_severity', 'high'),
                'not_applicable', JSON_OBJECT('mode', 'approval_required', 'champion_max_severity', 'high'),
                'risk_accepted', JSON_OBJECT('mode', 'approval_required', 'champion_max_severity', 'high'),
                'duplicate', JSON_OBJECT('mode', 'approval_required', 'champion_max_severity', 'high'),
                'severity', JSON_OBJECT('mode', 'approval_required', 'champion_max_severity', 'high')),
        'max_risk_acceptance_days', JSON_OBJECT('critical', 30, 'high', 90, 'medium', 180, 'low', 365, 'info', 365),
        'mitigation_hold', JSON_OBJECT('enabled', TRUE, 'min_percent', 50, 'min_count', 10)),
        UTC_TIMESTAMP(6));

-- Saved filters, personal or shared with a team or the instance: a query string of the
-- list-findings operation, validated and canonicalized by the application.
CREATE TABLE saved_filters (
    id         BIGINT          NOT NULL AUTO_INCREMENT,
    -- The owner of a personal filter, the author of a shared one. Service accounts cannot
    -- have saved filters.
    user_id    BIGINT          NOT NULL,
    scope      VARCHAR(16)     NOT NULL DEFAULT 'personal',
    team_id    BIGINT          NULL,
    -- Names are unique per owner: person, team or instance.
    owner_key  VARCHAR(24)     AS (CASE scope
                                       WHEN 'personal' THEN CONCAT('u:', user_id)
                                       WHEN 'team' THEN CONCAT('t:', team_id)
                                       ELSE 'i' END) STORED,
    name       VARCHAR(100)    NOT NULL,
    query      VARCHAR(2000)   NOT NULL COLLATE utf8mb4_bin,
    created_at DATETIME(6)     NOT NULL,
    updated_at DATETIME(6)     NOT NULL,
    updated_by BIGINT          NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_saved_filters_owner_name (owner_key, name),
    KEY fk_saved_filters_team (team_id),
    KEY fk_saved_filters_updated_by (updated_by),
    KEY ix_saved_filters_scope (scope, team_id, name),
    KEY ix_saved_filters_user (user_id, scope, name),
    CONSTRAINT fk_saved_filters_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE RESTRICT,
    -- The team key cannot cascade (MySQL forbids it on a base column of a stored generated
    -- column): deleting a team deletes its filters first.
    CONSTRAINT fk_saved_filters_team FOREIGN KEY (team_id) REFERENCES teams (id) ON DELETE RESTRICT,
    CONSTRAINT fk_saved_filters_updated_by FOREIGN KEY (updated_by) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT ck_saved_filters_scope CHECK (scope IN ('personal', 'team', 'instance')),
    CONSTRAINT ck_saved_filters_team CHECK ((scope = 'team') = (team_id IS NOT NULL))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- -----------------------------------------------------------------------------
-- Assignment rules
-- -----------------------------------------------------------------------------
-- A product's rules are an ordered list of pattern → person, edited by whoever manages the
-- product; the first matching rule whose person may see the product wins. A pattern is a
-- CODEOWNERS path pattern or package:<glob>; a rule may be limited to one asset of the
-- product.
--
-- A CODEOWNERS file can be uploaded with a scan. It waits with the scan until the scan is
-- processed, then becomes the file of every asset the scan was applied to, unless a later
-- scan already brought one. Product rules come first, then the asset's CODEOWNERS file.
--
-- Rules assign new findings without an assignee when they are imported, and the unassigned
-- open findings of a product when someone applies them; the last application of each product
-- is kept for the UI.

CREATE TABLE assignment_rules (
    id           BIGINT          NOT NULL AUTO_INCREMENT,
    product_id   BIGINT          NOT NULL,
    -- 1-based order within the product; the list is replaced as a whole.
    position     INT             NOT NULL,
    pattern      VARCHAR(512)    NOT NULL COLLATE utf8mb4_bin,
    -- NULL: every asset of the product.
    asset_id     BIGINT          NULL,
    assignee_id  BIGINT          NOT NULL,
    created_at   DATETIME(6)     NOT NULL,
    created_by   BIGINT          NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_assignment_rules_position (product_id, position),
    KEY ix_assignment_rules_asset (asset_id),
    KEY ix_assignment_rules_assignee (assignee_id),
    CONSTRAINT fk_assignment_rules_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE CASCADE,
    CONSTRAINT fk_assignment_rules_asset FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE CASCADE,
    CONSTRAINT fk_assignment_rules_assignee FOREIGN KEY (assignee_id) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT fk_assignment_rules_created_by FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT ck_assignment_rules_position CHECK (position >= 1)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- The CODEOWNERS file uploaded with a scan, until the scan is processed.
CREATE TABLE scan_codeowners (
    scan_id      BIGINT          NOT NULL,
    content      MEDIUMBLOB      NOT NULL,
    PRIMARY KEY (scan_id),
    CONSTRAINT fk_scan_codeowners_scan FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- The current CODEOWNERS file of an asset: the one of the latest scan that brought one.
CREATE TABLE asset_codeowners (
    asset_id     BIGINT          NOT NULL,
    -- NULL once the scan is deleted; uploaded_at keeps the order.
    scan_id      BIGINT          NULL,
    uploaded_at  DATETIME(6)     NOT NULL,
    content      MEDIUMBLOB      NOT NULL,
    PRIMARY KEY (asset_id),
    KEY ix_asset_codeowners_scan (scan_id),
    CONSTRAINT fk_asset_codeowners_asset FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE CASCADE,
    CONSTRAINT fk_asset_codeowners_scan FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE SET NULL
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- The last application of a product's rules to its unassigned findings.
CREATE TABLE assignment_runs (
    product_id    BIGINT          NOT NULL,
    state         VARCHAR(16)     NOT NULL,
    requested_by  BIGINT          NULL,
    requested_at  DATETIME(6)     NOT NULL,
    finished_at   DATETIME(6)     NULL,
    -- Findings examined and assigned, and owners skipped by reason (JSON object).
    examined      INT             NOT NULL DEFAULT 0,
    assigned      INT             NOT NULL DEFAULT 0,
    skipped       JSON            NOT NULL,
    PRIMARY KEY (product_id),
    CONSTRAINT fk_assignment_runs_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE CASCADE,
    CONSTRAINT fk_assignment_runs_requested_by FOREIGN KEY (requested_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT ck_assignment_runs_state CHECK (state IN ('queued', 'running', 'done', 'failed'))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- -----------------------------------------------------------------------------
-- SLA policies
-- -----------------------------------------------------------------------------
-- A policy gives the days of the SLA per effective severity and criticality. There is one
-- instance policy (product_id NULL) and at most one per product, which replaces it as a whole.

CREATE TABLE sla_policies (
    id             BIGINT      NOT NULL AUTO_INCREMENT,
    -- NULL for the instance policy.
    product_id     BIGINT      NULL,
    -- Carries the unique key: one instance policy (0) and at most one per product.
    product_key    BIGINT AS (COALESCE(product_id, 0)) STORED NOT NULL,
    schema_version INT         NOT NULL,
    -- Validated by the application (sla.Policy).
    document       JSON        NOT NULL,
    -- Optimistic concurrency of policy edits.
    revision       INT         NOT NULL DEFAULT 1,
    -- NULL for the instance policy seeded by this migration.
    updated_by     BIGINT      NULL,
    updated_at     DATETIME(6) NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_sla_policies_product (product_key),
    -- The catalog removes the policy of a product it deletes (like its triage policy).
    CONSTRAINT fk_sla_policies_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE RESTRICT,
    CONSTRAINT fk_sla_policies_updated_by FOREIGN KEY (updated_by) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT ck_sla_policies_revision CHECK (revision >= 1)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- The default matrix (rows: effective severity, columns: criticality).
INSERT INTO sla_policies (product_id, schema_version, document, updated_at)
VALUES (NULL, 1, JSON_OBJECT(
        'schema_version', 1,
        'days', JSON_OBJECT(
                'critical', JSON_OBJECT('critical', 7, 'high', 15, 'medium', 30, 'low', 30),
                'high', JSON_OBJECT('critical', 15, 'high', 30, 'medium', 60, 'low', 90),
                'medium', JSON_OBJECT('critical', 30, 'high', 90, 'medium', 90, 'low', 180),
                'low', JSON_OBJECT('critical', 90, 'high', 180, 'medium', 180, 'low', 365),
                'info', JSON_OBJECT('critical', CAST('null' AS JSON), 'high', CAST('null' AS JSON),
                                    'medium', CAST('null' AS JSON), 'low', CAST('null' AS JSON))),
        'assessment_days', 7,
        'grace_days', 7,
        'warning_days', 7),
        UTC_TIMESTAMP(6));

-- Products whose findings need their SLA days and counts recomputed: requested in the
-- transaction of a change (policy, product or asset criticality, version state, archiving
-- or restoring an asset, product or team) and worked off by the sla.recompute job, which removes a row only if no newer request
-- arrived meanwhile (generation).
CREATE TABLE sla_recompute (
    product_id   BIGINT      NOT NULL,
    generation   BIGINT      NOT NULL DEFAULT 1,
    requested_at DATETIME(6) NOT NULL,
    PRIMARY KEY (product_id),
    -- A pending request does not keep an (empty) product from being deleted.
    CONSTRAINT fk_sla_recompute_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE CASCADE
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- -----------------------------------------------------------------------------
-- Dashboards and trends
-- -----------------------------------------------------------------------------
-- Global and team dashboards read per-product summaries that the metrics.refresh job keeps
-- current; the product dashboard computes the same numbers live. Transactions that change
-- findings append a row to metrics_changes, so the job refreshes exactly the products that
-- changed, also when a transaction commits long after it started.
--
-- The metrics.snapshot job writes one day per product and effective severity just after
-- midnight UTC (or reconstructs days it missed; so does `triagex metrics backfill`).
-- metrics.refresh keeps the SLA compliance by due month next to the dashboard summaries.

-- Insert-only change log: one row per transaction that changed findings of a product.
-- No foreign key: it would take a shared lock on the product row in every triage
-- transaction. The job skips and removes rows of deleted products.
CREATE TABLE metrics_changes (
    id         BIGINT      NOT NULL AUTO_INCREMENT,
    product_id BIGINT      NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- When each product's summary was computed, and the UTC day its 7/30-day windows end on.
CREATE TABLE metrics_products (
    product_id   BIGINT      NOT NULL,
    refreshed_at DATETIME(6) NOT NULL,
    day          DATE        NOT NULL,
    PRIMARY KEY (product_id),
    CONSTRAINT fk_metrics_products_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE CASCADE
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- Per product and effective severity; a row only where a count is non-zero.
CREATE TABLE metrics_severities (
    product_id            BIGINT      NOT NULL,
    severity              VARCHAR(16) NOT NULL,
    -- Counted active (open, new or confirmed, on an active or maintained version).
    active                INT         NOT NULL DEFAULT 0,
    -- SLA status of the counted active findings at refreshed_at.
    overdue               INT         NOT NULL DEFAULT 0,
    due_soon              INT         NOT NULL DEFAULT 0,
    -- Open findings with an occurrence in the state.
    triage_new            INT         NOT NULL DEFAULT 0,
    triage_confirmed      INT         NOT NULL DEFAULT 0,
    triage_false_positive INT         NOT NULL DEFAULT 0,
    triage_risk_accepted  INT         NOT NULL DEFAULT 0,
    triage_not_applicable INT         NOT NULL DEFAULT 0,
    triage_duplicate      INT         NOT NULL DEFAULT 0,
    -- First seen / mitigated since 00:00 UTC of day - 6 and day - 29.
    new_week              INT         NOT NULL DEFAULT 0,
    new_month             INT         NOT NULL DEFAULT 0,
    mitigated_week        INT         NOT NULL DEFAULT 0,
    mitigated_month       INT         NOT NULL DEFAULT 0,
    -- Counted active findings in the KEV catalog, and per priority band of the risk score.
    kev                   INT         NOT NULL DEFAULT 0,
    p1                    INT         NOT NULL DEFAULT 0,
    p2                    INT         NOT NULL DEFAULT 0,
    p3                    INT         NOT NULL DEFAULT 0,
    p4                    INT         NOT NULL DEFAULT 0,
    PRIMARY KEY (product_id, severity),
    CONSTRAINT fk_metrics_severities_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE CASCADE,
    CONSTRAINT ck_metrics_severities_severity CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown'))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- Counted active findings per product, tool (exact name, as in finding_sources) and
-- effective severity; a finding reported by two tools counts for both.
CREATE TABLE metrics_tools (
    product_id BIGINT       NOT NULL,
    tool       VARCHAR(128) NOT NULL COLLATE utf8mb4_bin,
    severity   VARCHAR(16)  NOT NULL,
    active     INT          NOT NULL,
    PRIMARY KEY (product_id, tool, severity),
    CONSTRAINT fk_metrics_tools_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE CASCADE,
    CONSTRAINT ck_metrics_tools_severity CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown'))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- The refresh job's clock: SLA statuses that changed by time since last_run_at are
-- refreshed, and every product once per UTC day (full_day).
CREATE TABLE metrics_state (
    id          TINYINT     NOT NULL,
    last_run_at DATETIME(6) NULL,
    full_day    DATE        NULL,
    PRIMARY KEY (id),
    CONSTRAINT ck_metrics_state_single CHECK (id = 1)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

INSERT INTO metrics_state (id) VALUES (1);

-- The days written; a day is visible once its row exists, which is written after all
-- of the day's other rows.
CREATE TABLE metrics_days (
    day           DATE        NOT NULL,
    -- Reconstructed from the findings' times instead of captured live.
    reconstructed BOOLEAN     NOT NULL,
    written_at    DATETIME(6) NOT NULL,
    PRIMARY KEY (day)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- Per product, day and effective severity; a row only where a count is non-zero.
CREATE TABLE metrics_daily (
    product_id      BIGINT      NOT NULL,
    day             DATE        NOT NULL,
    severity        VARCHAR(16) NOT NULL,
    -- At the end of the day: counted active, and of those due by then.
    active          INT         NOT NULL DEFAULT 0,
    overdue         INT         NOT NULL DEFAULT 0,
    -- During the day: first seen; last open occurrence mitigated; of those, in SLA
    -- scope (remediated) and after the due date.
    new             INT         NOT NULL DEFAULT 0,
    mitigated       INT         NOT NULL DEFAULT 0,
    remediated      INT         NOT NULL DEFAULT 0,
    remediated_late INT         NOT NULL DEFAULT 0,
    PRIMARY KEY (product_id, day, severity),
    CONSTRAINT fk_metrics_daily_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE CASCADE,
    CONSTRAINT ck_metrics_daily_severity CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown'))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- Time-to-remediate histogram of the findings remediated on the day (bucket 0..18,
-- bounds in internal/metrics); non-zero buckets only.
CREATE TABLE metrics_daily_ttr (
    product_id BIGINT      NOT NULL,
    day        DATE        NOT NULL,
    severity   VARCHAR(16) NOT NULL,
    bucket     TINYINT     NOT NULL,
    findings   INT         NOT NULL,
    PRIMARY KEY (product_id, day, severity, bucket),
    CONSTRAINT fk_metrics_daily_ttr_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE CASCADE,
    CONSTRAINT ck_metrics_daily_ttr_severity CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')),
    CONSTRAINT ck_metrics_daily_ttr_bucket CHECK (bucket BETWEEN 0 AND 18)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- The sums of metrics_daily and metrics_daily_ttr over every product, for callers who
-- see the whole instance.
CREATE TABLE metrics_instance_daily (
    day             DATE        NOT NULL,
    severity        VARCHAR(16) NOT NULL,
    active          INT         NOT NULL DEFAULT 0,
    overdue         INT         NOT NULL DEFAULT 0,
    new             INT         NOT NULL DEFAULT 0,
    mitigated       INT         NOT NULL DEFAULT 0,
    remediated      INT         NOT NULL DEFAULT 0,
    remediated_late INT         NOT NULL DEFAULT 0,
    PRIMARY KEY (day, severity),
    CONSTRAINT ck_metrics_instance_daily_severity CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown'))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

CREATE TABLE metrics_instance_ttr (
    day      DATE        NOT NULL,
    severity VARCHAR(16) NOT NULL,
    bucket   TINYINT     NOT NULL,
    findings INT         NOT NULL,
    PRIMARY KEY (day, severity, bucket),
    CONSTRAINT ck_metrics_instance_ttr_severity CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')),
    CONSTRAINT ck_metrics_instance_ttr_bucket CHECK (bucket BETWEEN 0 AND 18)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- SLA compliance by due month (the first day of the month): findings in SLA scope due
-- in the month and by now, remediated in time, late, or still open.
CREATE TABLE metrics_compliance (
    product_id BIGINT      NOT NULL,
    month      DATE        NOT NULL,
    severity   VARCHAR(16) NOT NULL,
    met        INT         NOT NULL DEFAULT 0,
    late       INT         NOT NULL DEFAULT 0,
    open       INT         NOT NULL DEFAULT 0,
    PRIMARY KEY (product_id, month, severity),
    CONSTRAINT fk_metrics_compliance_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE CASCADE,
    CONSTRAINT ck_metrics_compliance_severity CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')),
    CONSTRAINT ck_metrics_compliance_month CHECK (DAYOFMONTH(month) = 1)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- -----------------------------------------------------------------------------
-- Notifications
-- -----------------------------------------------------------------------------
-- Changes that someone must learn about write a row to notification_outbox in their own
-- transaction (package notify/outbox). The dispatcher of each server instance claims outbox
-- rows (FOR UPDATE SKIP LOCKED), resolves and checks the recipients and writes
-- notifications, digest items and e-mail deliveries in one transaction, then deletes the
-- rows.

-- No foreign keys: a producer must never fail because of the outbox, and the dispatcher skips
-- rows whose subject is gone.
CREATE TABLE notification_outbox (
    id         BIGINT      NOT NULL AUTO_INCREMENT,
    -- The event (finding event type, scan_held, version_end_of_life, ...).
    event      VARCHAR(32) NOT NULL,
    finding_id BIGINT      NULL,
    product_id BIGINT      NULL,
    -- Who caused the event; NULL for the system and the CLI.
    actor_id   BIGINT      NULL,
    -- The person the event is about (account security, assignee).
    user_id    BIGINT      NULL,
    -- IDs and enumerations only, never text written by people or tools.
    details    JSON        NOT NULL,
    created_at DATETIME(6) NOT NULL,
    PRIMARY KEY (id)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- Display values are captured at fan-out (finding title, product and actor names); reads show
-- only rows whose product the reader can still view.
CREATE TABLE notifications (
    id         BIGINT      NOT NULL AUTO_INCREMENT,
    user_id    BIGINT      NOT NULL,
    kind       VARCHAR(32) NOT NULL,
    -- NULL for notifications that are not about one product.
    product_id BIGINT      NULL,
    finding_id BIGINT      NULL,
    -- Events grouped into this notification (bulk actions, digests).
    count      INT         NOT NULL DEFAULT 1,
    -- Display values captured at fan-out (title, names, counts per kind of a digest).
    params     JSON        NOT NULL,
    created_at DATETIME(6) NOT NULL,
    read_at    DATETIME(6) NULL,
    PRIMARY KEY (id),
    -- The reader's list, newest first, and the unread count.
    KEY ix_notifications_user (user_id, id),
    KEY ix_notifications_user_unread (user_id, read_at),
    -- Retention.
    KEY ix_notifications_created (created_at),
    KEY ix_notifications_product (product_id),
    KEY ix_notifications_finding (finding_id),
    -- People are never deleted; notifications go with their product or finding.
    CONSTRAINT fk_notifications_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT fk_notifications_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE CASCADE,
    CONSTRAINT fk_notifications_finding FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE CASCADE,
    CONSTRAINT ck_notifications_count CHECK (count >= 1)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

CREATE TABLE notification_preferences (
    user_id  BIGINT      NOT NULL,
    kind     VARCHAR(32) NOT NULL,
    -- NULL: the default of the kind.
    delivery VARCHAR(10) NULL,
    email    BOOLEAN     NULL,
    PRIMARY KEY (user_id, kind),
    CONSTRAINT fk_notification_preferences_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT ck_notification_preferences_delivery CHECK (delivery IN ('immediate', 'digest', 'off'))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- Events waiting for the daily digest, counted per person, product and kind.
CREATE TABLE notification_digest_items (
    user_id    BIGINT      NOT NULL,
    product_id BIGINT      NOT NULL,
    kind       VARCHAR(32) NOT NULL,
    count      INT         NOT NULL,
    -- Whether the digest e-mail includes the item.
    email      BOOLEAN     NOT NULL,
    -- The first event counted: items are digested after the next digest hour.
    first_at   DATETIME(6) NOT NULL,
    PRIMARY KEY (user_id, product_id, kind),
    KEY ix_notification_digest_items_first (first_at),
    KEY ix_notification_digest_items_product (product_id),
    CONSTRAINT fk_notification_digest_items_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT fk_notification_digest_items_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE CASCADE,
    CONSTRAINT ck_notification_digest_items_count CHECK (count >= 1)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- Deadlines announced: a finding is announced again only for another due date.
CREATE TABLE notification_marks (
    finding_id BIGINT      NOT NULL,
    kind       VARCHAR(32) NOT NULL,
    due_at     DATETIME(6) NOT NULL,
    PRIMARY KEY (finding_id, kind),
    -- Marks older than the deadline window are deleted.
    KEY ix_notification_marks_due (due_at),
    CONSTRAINT fk_notification_marks_finding FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE CASCADE
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- The messages of the notify.email job. A delivery is rendered at fan-out, but the job may
-- send it hours later (retries while the mail server fails). Before each attempt the job
-- checks that the person is still active, that the stored address is still the account's
-- address and, for a delivery about a product, that the person still holds the permission of
-- the fan-out on the product's current team. A delivery that fails a check is not sent and
-- becomes 'skipped' with the reason.
CREATE TABLE email_deliveries (
    id          BIGINT        NOT NULL AUTO_INCREMENT,
    user_id     BIGINT        NOT NULL,
    -- The notification kind; 'digest' for the daily summary.
    kind        VARCHAR(32)   NOT NULL,
    -- The product of the notification; NULL for account notifications and digests.
    product_id  BIGINT        NULL,
    address     VARCHAR(254)  NOT NULL,
    subject     VARCHAR(255)  NOT NULL,
    body        TEXT          NOT NULL,
    status      VARCHAR(8)    NOT NULL DEFAULT 'pending',
    attempts    INT           NOT NULL DEFAULT 0,
    last_error  VARCHAR(2000) NOT NULL DEFAULT '',
    skip_reason VARCHAR(16)   NOT NULL DEFAULT '',
    created_at  DATETIME(6)   NOT NULL,
    sent_at     DATETIME(6)   NULL,
    PRIMARY KEY (id),
    -- The hourly limit per person.
    KEY ix_email_deliveries_user (user_id, created_at),
    -- Retention and the administrators' list.
    KEY ix_email_deliveries_created (created_at),
    KEY ix_email_deliveries_status (status, id),
    KEY fk_email_deliveries_product (product_id),
    CONSTRAINT fk_email_deliveries_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT fk_email_deliveries_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE CASCADE,
    CONSTRAINT ck_email_deliveries_status CHECK (status IN ('pending', 'sent', 'failed', 'skipped')),
    CONSTRAINT ck_email_deliveries_skip_reason CHECK (
        (status = 'skipped' AND skip_reason IN ('inactive', 'address_changed', 'no_access'))
            OR (status <> 'skipped' AND skip_reason = ''))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- -----------------------------------------------------------------------------
-- Jira integration
-- -----------------------------------------------------------------------------

-- A connection is a Jira site that an Instance Admin configured: its address, kind and the
-- credentials of one technical account. The API token or personal access token is encrypted
-- with the secrets key ring (purpose jira_token, owner = the connection) and never returned.
CREATE TABLE jira_connections (
    id                   BIGINT          NOT NULL AUTO_INCREMENT,
    name                 VARCHAR(100)    NOT NULL,
    -- https URL of the site, e.g. https://example.atlassian.net or
    -- https://jira.example.com/jira, without a trailing slash.
    base_url             VARCHAR(512)    NOT NULL,
    kind                 VARCHAR(16)     NOT NULL,
    -- Cloud: the account's e-mail address (basic authentication with the API
    -- token); empty for Data Center (bearer personal access token).
    account_email        VARCHAR(254)    NOT NULL DEFAULT '',
    -- The key of secrets.keys_file that encrypted the token, and nonce, ciphertext
    -- and tag (AES-256-GCM).
    token_key_id         VARCHAR(32)     NOT NULL,
    token_ciphertext     VARBINARY(2048) NOT NULL,
    -- Scanner descriptions and remediation texts in issues (off by default: a Jira
    -- site may be a third party).
    include_descriptions TINYINT(1)      NOT NULL DEFAULT 0,
    enabled              TINYINT(1)      NOT NULL DEFAULT 1,
    -- The display name of the account at the last successful connection test.
    account_name         VARCHAR(255)    NOT NULL DEFAULT '',
    -- When the last synchronization run finished without a connection error.
    last_sync_at         DATETIME(6)     NULL,
    -- The last failure of a test, a synchronization or a write, as shown to the
    -- administrator: a classification, never a response body or an address.
    last_error           VARCHAR(512)    NOT NULL DEFAULT '',
    last_error_at        DATETIME(6)     NULL,
    created_at           DATETIME(6)     NOT NULL,
    created_by           BIGINT          NULL,
    updated_at           DATETIME(6)     NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_jira_connections_name (name),
    CONSTRAINT fk_jira_connections_created_by FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT ck_jira_connections_kind CHECK (kind IN ('cloud', 'data_center')),
    CONSTRAINT ck_jira_connections_email CHECK ((kind = 'cloud') = (account_email <> ''))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- A product is mapped to a connection, a Jira project and an issue type, and optionally to a
-- status that issues are moved to when TriageX sees their findings fixed.
CREATE TABLE jira_product_mappings (
    product_id      BIGINT       NOT NULL,
    connection_id   BIGINT       NOT NULL,
    project_key     VARCHAR(64)  NOT NULL COLLATE utf8mb4_bin,
    -- Names as Jira showed them when the mapping was saved, for display.
    project_name    VARCHAR(255) NOT NULL DEFAULT '',
    issue_type_id   VARCHAR(32)  NOT NULL,
    issue_type_name VARCHAR(255) NOT NULL DEFAULT '',
    -- The status issues are moved to when all their findings are mitigated; empty
    -- for a comment only.
    done_status     VARCHAR(255) NOT NULL DEFAULT '',
    updated_at      DATETIME(6)  NOT NULL,
    updated_by      BIGINT       NULL,
    PRIMARY KEY (product_id),
    KEY ix_jira_product_mappings_connection (connection_id),
    -- Configuration of the product: removed with it (only empty products are deleted).
    CONSTRAINT fk_jira_product_mappings_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE CASCADE,
    -- A connection in use is disabled, not deleted.
    CONSTRAINT fk_jira_product_mappings_connection FOREIGN KEY (connection_id) REFERENCES jira_connections (id) ON DELETE RESTRICT,
    CONSTRAINT fk_jira_product_mappings_updated_by FOREIGN KEY (updated_by) REFERENCES users (id) ON DELETE SET NULL
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- An issue is created from one finding or from a selection of findings of one product; the
-- link rows say which. The row is written as pending by the request and filled in by the job
-- that creates the issue in Jira; the synchronization job keeps the Jira status (shown, never
-- applied to findings) and reported_state, what TriageX last told Jira: open, or mitigated
-- when no linked finding is open any more.
--
-- The synchronization reads issues in batches by ID. Issues that Jira no longer finds
-- (missing) are left out of them, because Jira Data Center refuses a whole search for one
-- unknown ID; they are read one by one once a day, and the mark is cleared when Jira finds
-- them again.
CREATE TABLE jira_issues (
    id              BIGINT       NOT NULL AUTO_INCREMENT,
    connection_id   BIGINT       NOT NULL,
    product_id      BIGINT       NOT NULL,
    -- pending until the job created it, failed when it gave up.
    state           VARCHAR(16)  NOT NULL,
    -- One issue for several findings (a selection), or one per finding.
    grouped         TINYINT(1)   NOT NULL DEFAULT 0,
    -- The summary of a grouped issue, as the person wrote it; empty otherwise.
    summary         VARCHAR(255) NOT NULL DEFAULT '',
    -- Jira's ID is stable; the key changes when the issue moves to another project.
    remote_id       VARCHAR(32)  NULL COLLATE utf8mb4_bin,
    issue_key       VARCHAR(64)  NULL COLLATE utf8mb4_bin,
    -- The project and issue type of the product mapping when the issue was
    -- requested; the project changes when the issue moves in Jira.
    project_key     VARCHAR(64)  NOT NULL COLLATE utf8mb4_bin,
    issue_type_id   VARCHAR(32)  NOT NULL,
    status_name     VARCHAR(255) NOT NULL DEFAULT '',
    -- Jira's status category: new (to do), indeterminate (in progress) or done.
    status_category VARCHAR(16)  NOT NULL DEFAULT '',
    assignee_name   VARCHAR(255) NOT NULL DEFAULT '',
    resolution      VARCHAR(255) NOT NULL DEFAULT '',
    -- Set when Jira no longer finds the issue (deleted, or moved out of the account's sight).
    missing         TINYINT(1)   NOT NULL DEFAULT 0,
    synced_at       DATETIME(6)  NULL,
    reported_state  VARCHAR(16)  NOT NULL DEFAULT 'open',
    -- The last failed comment or transition.
    last_error      VARCHAR(512) NOT NULL DEFAULT '',
    last_error_at   DATETIME(6)  NULL,
    -- The last failure to read the issue, which does not stop the run of its connection;
    -- cleared by the next successful read.
    sync_error      VARCHAR(512) NOT NULL DEFAULT '',
    sync_error_at   DATETIME(6)  NULL,
    created_at      DATETIME(6)  NOT NULL,
    created_by      BIGINT       NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_jira_issues_remote (connection_id, remote_id),
    KEY ix_jira_issues_product (product_id),
    KEY fk_jira_issues_created_by (created_by),
    -- The batches and the missing issues are both range scans.
    KEY ix_jira_issues_sync_missing (connection_id, state, missing, id),
    CONSTRAINT fk_jira_issues_connection FOREIGN KEY (connection_id) REFERENCES jira_connections (id) ON DELETE RESTRICT,
    CONSTRAINT fk_jira_issues_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE CASCADE,
    CONSTRAINT fk_jira_issues_created_by FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT ck_jira_issues_state CHECK (state IN ('pending', 'created', 'failed')),
    CONSTRAINT ck_jira_issues_status_category CHECK (status_category IN ('', 'new', 'indeterminate', 'done')),
    CONSTRAINT ck_jira_issues_reported CHECK (reported_state IN ('open', 'mitigated')),
    CONSTRAINT ck_jira_issues_created CHECK (state <> 'created' OR (remote_id IS NOT NULL AND issue_key IS NOT NULL))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

CREATE TABLE jira_issue_findings (
    issue_id      BIGINT NOT NULL,
    finding_id    BIGINT NOT NULL,
    -- Denormalized from the issue: a finding has at most one issue per connection.
    connection_id BIGINT NOT NULL,
    PRIMARY KEY (issue_id, finding_id),
    UNIQUE KEY uq_jira_issue_findings_finding (finding_id, connection_id),
    CONSTRAINT fk_jira_issue_findings_issue FOREIGN KEY (issue_id) REFERENCES jira_issues (id) ON DELETE CASCADE,
    CONSTRAINT fk_jira_issue_findings_finding FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE CASCADE,
    CONSTRAINT fk_jira_issue_findings_connection FOREIGN KEY (connection_id) REFERENCES jira_connections (id) ON DELETE RESTRICT
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- -----------------------------------------------------------------------------
-- Components and license compliance
-- -----------------------------------------------------------------------------
-- SBOMs (CycloneDX, SPDX) list the packages of what was scanned; each version keeps the
-- current components per scan scope (version, format, tool), replaced by the scope's next
-- SBOM like its findings.

-- The instance-wide catalog of packages: one row per package key (the package URL without
-- version, or name:<name>, the same key as findings.package), so that "which versions contain
-- log4j-core" is one index range. It holds no product data; who contains a component is in
-- version_components.
CREATE TABLE components (
    id          BIGINT          NOT NULL AUTO_INCREMENT,
    package_key VARCHAR(512)    NOT NULL COLLATE utf8mb4_bin,
    -- The package URL type (npm, maven, deb, ...); empty without a package URL.
    ecosystem   VARCHAR(64)     NOT NULL DEFAULT '',
    -- Display name: the package URL's namespace and name, else the document's.
    name        VARCHAR(512)    NOT NULL,
    -- The last segment of the name ("log4j-core" of "org.apache.logging.log4j/
    -- log4j-core"), so that a search by it finds the package.
    short_name  VARCHAR(255)    NOT NULL,
    created_at  DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_components_package_key (package_key),
    KEY ix_components_name (name),
    KEY ix_components_short_name (short_name)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- The large table (about 20 million rows for 500 products with 20 active versions of 2,000
-- components). asset_id and product_id are copied from the version, since assets never move
-- between products, so that the component view filters by the caller's products without a
-- join.
CREATE TABLE version_components (
    id                BIGINT          NOT NULL AUTO_INCREMENT,
    version_id        BIGINT          NOT NULL,
    component_id      BIGINT          NOT NULL,
    asset_id          BIGINT          NOT NULL,
    product_id        BIGINT          NOT NULL,
    -- The scan scope that lists the component.
    format            VARCHAR(32)     NOT NULL,
    tool              VARCHAR(128)    NOT NULL COLLATE utf8mb4_bin,
    -- As written; empty when the SBOM names none.
    component_version VARCHAR(255)    NOT NULL DEFAULT '' COLLATE utf8mb4_bin,
    package_url       VARCHAR(512)    NOT NULL DEFAULT '' COLLATE utf8mb4_bin,
    dependency        VARCHAR(16)     NOT NULL,
    -- The license expression or list as written; normalized when it is evaluated.
    licenses          VARCHAR(1024)   NOT NULL DEFAULT '',
    -- The scan that listed the component first in this scope, and last.
    first_scan_id     BIGINT          NOT NULL,
    last_scan_id      BIGINT          NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_version_components (version_id, format, tool, component_id, component_version),
    KEY ix_version_components_component (component_id, product_id, version_id),
    KEY ix_version_components_first_scan (first_scan_id),
    KEY ix_version_components_last_scan (last_scan_id),
    CONSTRAINT fk_version_components_version FOREIGN KEY (version_id) REFERENCES versions (id) ON DELETE RESTRICT,
    CONSTRAINT fk_version_components_component FOREIGN KEY (component_id) REFERENCES components (id) ON DELETE RESTRICT,
    CONSTRAINT fk_version_components_asset FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE RESTRICT,
    CONSTRAINT fk_version_components_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE RESTRICT,
    CONSTRAINT fk_version_components_first_scan FOREIGN KEY (first_scan_id) REFERENCES scans (id) ON DELETE RESTRICT,
    CONSTRAINT fk_version_components_last_scan FOREIGN KEY (last_scan_id) REFERENCES scans (id) ON DELETE RESTRICT,
    CONSTRAINT ck_version_components_dependency CHECK (dependency IN ('direct', 'transitive', 'unknown'))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- One row: the instance license policy and what the license.reevaluate job last evaluated.
CREATE TABLE license_policy (
    id                   TINYINT     NOT NULL,
    -- NULL: the default policy (license.DefaultPolicy), until somebody changes it.
    schema_version       INT         NULL,
    -- Validated by the application (license.Policy).
    document             JSON        NULL,
    -- Optimistic concurrency of policy edits; 0 for the default policy.
    revision             INT         NOT NULL DEFAULT 0,
    updated_by           BIGINT      NULL,
    updated_at           DATETIME(6) NULL,
    -- The policy the license.reevaluate job last applied to the stored components,
    -- with the normalizer version it used (license.NormalizerVersion). NULL: never,
    -- so the first run evaluates everything.
    evaluated_revision   INT         NULL,
    evaluated_document   JSON        NULL,
    evaluated_normalizer INT         NULL,
    evaluated_at         DATETIME(6) NULL,
    PRIMARY KEY (id),
    CONSTRAINT fk_license_policy_updated_by FOREIGN KEY (updated_by) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT ck_license_policy_single CHECK (id = 1),
    CONSTRAINT ck_license_policy_revision CHECK (revision >= 0),
    CONSTRAINT ck_license_policy_document CHECK ((document IS NULL) = (schema_version IS NULL))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

INSERT INTO license_policy (id) VALUES (1);

-- -----------------------------------------------------------------------------
-- Vulnerability intelligence
-- -----------------------------------------------------------------------------
-- The CISA KEV catalog and FIRST EPSS scores, loaded from files by an Instance Admin or the
-- operator, or downloaded daily when enabled.
--
-- Every load is a generation: its rows are written under the load's ID in batches (an EPSS
-- file has about 420,000 rows, and no transaction may take long), and the generation becomes
-- current in one small transaction. Readers therefore see either the old or the new data,
-- never a mix. intel_state names per kind the current generation (what imports and the API
-- use) and the generation the findings reflect; the intel.apply job moves findings from one
-- to the other, and deletes the rows of generations nobody uses any more.

CREATE TABLE intel_loads (
    id           BIGINT       NOT NULL AUTO_INCREMENT,
    kind         VARCHAR(8)   NOT NULL,
    -- loading: rows being written; staged: complete, waiting for intel.apply;
    -- current: the generation in use; replaced: a newer one is current;
    -- discarded: never used (a newer load was staged first, or it was abandoned).
    state        VARCHAR(16)  NOT NULL,
    -- upload (API), cli (triagex intel load) or download.
    source       VARCHAR(16)  NOT NULL,
    -- The file's own date: KEV dateReleased, EPSS score_date. Staleness counts from it.
    file_date    DATETIME(6)  NOT NULL,
    -- KEV catalogVersion, EPSS model_version.
    file_version VARCHAR(64)  NOT NULL DEFAULT '',
    sha256       BINARY(32)   NOT NULL,
    entries      INT          NOT NULL,
    loaded_by    BIGINT       NULL,
    actor_name   VARCHAR(64)  NOT NULL,
    created_at   DATETIME(6)  NOT NULL,
    activated_at DATETIME(6)  NULL,
    PRIMARY KEY (id),
    KEY ix_intel_loads_kind (kind, id),
    CONSTRAINT fk_intel_loads_user FOREIGN KEY (loaded_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT ck_intel_loads_kind CHECK (kind IN ('kev', 'epss')),
    CONSTRAINT ck_intel_loads_state CHECK (state IN ('loading', 'staged', 'current', 'replaced', 'discarded')),
    CONSTRAINT ck_intel_loads_source CHECK (source IN ('upload', 'cli', 'download')),
    CONSTRAINT ck_intel_loads_entries CHECK (entries >= 0)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- One row per CVE of a KEV generation.
CREATE TABLE kev_entries (
    load_id         BIGINT        NOT NULL,
    cve             VARCHAR(32)   NOT NULL COLLATE utf8mb4_bin,
    date_added      DATE          NOT NULL,
    due_date        DATE          NULL,
    -- knownRansomwareCampaignUse is "Known".
    ransomware      BOOLEAN       NOT NULL,
    vendor          VARCHAR(255)  NOT NULL,
    product         VARCHAR(255)  NOT NULL,
    name            VARCHAR(255)  NOT NULL,
    required_action VARCHAR(1024) NOT NULL,
    PRIMARY KEY (load_id, cve),
    CONSTRAINT fk_kev_entries_load FOREIGN KEY (load_id) REFERENCES intel_loads (id) ON DELETE RESTRICT
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- One row per CVE of an EPSS generation.
CREATE TABLE epss_scores (
    load_id    BIGINT       NOT NULL,
    cve        VARCHAR(32)  NOT NULL COLLATE utf8mb4_bin,
    epss       DECIMAL(6, 5) NOT NULL,
    percentile DECIMAL(6, 5) NOT NULL,
    band       DECIMAL(3, 2) NOT NULL,
    PRIMARY KEY (load_id, cve),
    CONSTRAINT fk_epss_scores_load FOREIGN KEY (load_id) REFERENCES intel_loads (id) ON DELETE RESTRICT,
    CONSTRAINT ck_epss_scores_range CHECK (epss BETWEEN 0 AND 1 AND percentile BETWEEN 0 AND 1 AND band BETWEEN 0 AND 1)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- One row per kind. Imports read it FOR SHARE; intel.apply changes current_load_id
-- under an exclusive lock, so that a finding inserted with the old generation's
-- values is committed before the job moves findings to the new one.
CREATE TABLE intel_state (
    kind                  VARCHAR(8)   NOT NULL,
    current_load_id       BIGINT       NULL,
    findings_load_id      BIGINT       NULL,
    -- The daily download: the last attempt, the last success, the error of
    -- the last failure and since when it fails.
    download_attempted_at DATETIME(6)  NULL,
    download_succeeded_at DATETIME(6)  NULL,
    download_error        VARCHAR(255) NOT NULL DEFAULT '',
    download_failing_since DATETIME(6) NULL,
    -- Instance Admins were told once that the data is stale / the download fails.
    stale_notified_at     DATETIME(6)  NULL,
    failure_notified_at   DATETIME(6)  NULL,
    PRIMARY KEY (kind),
    CONSTRAINT fk_intel_state_current FOREIGN KEY (current_load_id) REFERENCES intel_loads (id) ON DELETE RESTRICT,
    CONSTRAINT fk_intel_state_findings FOREIGN KEY (findings_load_id) REFERENCES intel_loads (id) ON DELETE RESTRICT,
    CONSTRAINT ck_intel_state_kind CHECK (kind IN ('kev', 'epss'))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

INSERT INTO intel_state (kind)
VALUES ('kev'),
       ('epss');

-- The values that findings are sorted and filtered by, for findings whose CVE is in the KEV
-- catalog or has an EPSS score (a missing row: neither): kev and the EPSS band, so that a
-- daily EPSS file rewrites only the findings whose band changed. The exact score and the KEV
-- details are read from the current generation for the rows shown. A table of its own rather
-- than columns of findings (see there); the daily updates also lock these rows, not the
-- findings that triage and imports change.
CREATE TABLE finding_intel (
    finding_id       BIGINT        NOT NULL,
    -- Denormalized like findings.product_id (assets never change product), for the
    -- scope of the list.
    product_id       BIGINT        NOT NULL,
    -- The finding's vulnerability_id, which never changes, for updates by CVE.
    vulnerability_id VARCHAR(255)  NOT NULL COLLATE utf8mb4_bin,
    kev              BOOLEAN       NOT NULL DEFAULT FALSE,
    -- The EPSS score floored to 0.01 below 0.1 and to 0.05 from 0.1 (intel.Band).
    epss_band        DECIMAL(3, 2) NULL,
    PRIMARY KEY (finding_id),
    KEY ix_finding_intel_cve (vulnerability_id),
    -- The kev filter: KEV findings are few, so the list starts from them.
    KEY ix_finding_intel_kev (kev, product_id, finding_id),
    -- The EPSS sort, for some products and for all.
    KEY ix_finding_intel_product_epss (product_id, epss_band, finding_id),
    KEY ix_finding_intel_epss (epss_band, finding_id),
    CONSTRAINT fk_finding_intel_finding FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE CASCADE,
    CONSTRAINT ck_finding_intel_band CHECK (epss_band BETWEEN 0 AND 1)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- -----------------------------------------------------------------------------
-- Risk score
-- -----------------------------------------------------------------------------
-- A score from 0 to 100 per finding from its severity, the vulnerability intelligence, the
-- asset's context and tag modifiers, with weights in the instance risk policy. Imports,
-- severity overrides and intelligence loads score their findings in their own transactions;
-- changes of the policy, of a product's or asset's context and of tags request a recompute of
-- the product's findings (risk_recompute, like sla_recompute), which the risk.recompute job
-- works off in batches.

CREATE TABLE risk_policy (
    id             TINYINT     NOT NULL,
    -- NULL: the default policy (risk.DefaultPolicy), until somebody changes it.
    schema_version INT         NULL,
    -- Validated by the application (risk.Policy).
    document       JSON        NULL,
    -- Optimistic concurrency of policy edits; 0 for the default policy.
    revision       INT         NOT NULL DEFAULT 0,
    updated_by     BIGINT      NULL,
    updated_at     DATETIME(6) NULL,
    PRIMARY KEY (id),
    CONSTRAINT fk_risk_policy_updated_by FOREIGN KEY (updated_by) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT ck_risk_policy_single CHECK (id = 1),
    CONSTRAINT ck_risk_policy_revision CHECK (revision >= 0)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

INSERT INTO risk_policy (id) VALUES (1);

-- A row for every finding; a table of its own like finding_intel.
CREATE TABLE finding_risk (
    finding_id BIGINT           NOT NULL,
    -- Denormalized like findings.product_id, for the scope of the list.
    product_id BIGINT           NOT NULL,
    score      TINYINT UNSIGNED NOT NULL,
    PRIMARY KEY (finding_id),
    -- The risk sort and filters, for some products and for all.
    KEY ix_finding_risk_product_score (product_id, score, finding_id),
    KEY ix_finding_risk_score (score, finding_id),
    CONSTRAINT fk_finding_risk_finding FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE CASCADE,
    CONSTRAINT ck_finding_risk_score CHECK (score <= 100)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- Products whose findings the risk.recompute job scores again.
CREATE TABLE risk_recompute (
    product_id   BIGINT      NOT NULL,
    generation   BIGINT      NOT NULL DEFAULT 1,
    requested_at DATETIME(6) NOT NULL,
    PRIMARY KEY (product_id),
    CONSTRAINT fk_risk_recompute_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE CASCADE
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- -----------------------------------------------------------------------------
-- Assessments and manual findings
-- -----------------------------------------------------------------------------
-- A manual finding is a finding like any other: it is written by a "manual scan" (a scans row
-- of format manual without a report), so that findings, sources and occurrences keep their
-- foreign keys to scans, and every list, dashboard, gate and SLA counts it. Each manual
-- finding has its own source (tool "manual", a random fingerprint), so it never merges with
-- another finding. Drafts are not findings: testers write them in assessment_drafts, and
-- publishing turns them into findings through one manual scan.

CREATE TABLE assessments (
    id          BIGINT          NOT NULL AUTO_INCREMENT,
    name        VARCHAR(200)    NOT NULL,
    type        VARCHAR(16)     NOT NULL,
    status      VARCHAR(16)     NOT NULL,
    starts_on   DATE            NULL,
    ends_on     DATE            NULL,
    -- Markdown, at most 64 KiB each (checked by the application).
    scope       MEDIUMTEXT      NOT NULL,
    rules       MEDIUMTEXT      NOT NULL,
    -- Optimistic concurrency of edits.
    revision    INT             NOT NULL DEFAULT 0,
    created_by  BIGINT          NOT NULL,
    created_at  DATETIME(6)     NOT NULL,
    updated_at  DATETIME(6)     NOT NULL,
    -- Deleted assessments stay as rows (their files are removed and deleted from
    -- storage by the attachment cleanup); only assessments without published
    -- findings are deleted.
    deleted_at  DATETIME(6)     NULL,
    deleted_by  BIGINT          NULL,
    PRIMARY KEY (id),
    KEY ix_assessments_status (status, id),
    CONSTRAINT fk_assessments_created_by FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT ck_assessments_type CHECK (type IN ('pentest', 'red_team', 'code_review', 'audit', 'bug_bounty', 'other')),
    CONSTRAINT ck_assessments_status CHECK (status IN ('planned', 'in_progress', 'reporting', 'completed')),
    CONSTRAINT ck_assessments_dates CHECK (starts_on IS NULL OR ends_on IS NULL OR ends_on >= starts_on),
    CONSTRAINT ck_assessments_revision CHECK (revision >= 0),
    CONSTRAINT ck_assessments_deleted CHECK ((deleted_at IS NULL) = (deleted_by IS NULL))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- The products under test; at least one per assessment (checked by the application).
CREATE TABLE assessment_products (
    assessment_id BIGINT NOT NULL,
    product_id    BIGINT NOT NULL,
    PRIMARY KEY (assessment_id, product_id),
    KEY ix_assessment_products_product (product_id, assessment_id),
    CONSTRAINT fk_assessment_products_assessment FOREIGN KEY (assessment_id) REFERENCES assessments (id) ON DELETE CASCADE,
    CONSTRAINT fk_assessment_products_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE RESTRICT
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- Optional: the assets in scope, of products of the assessment. A product without
-- listed assets is in scope as a whole.
CREATE TABLE assessment_assets (
    assessment_id BIGINT NOT NULL,
    asset_id      BIGINT NOT NULL,
    product_id    BIGINT NOT NULL,
    PRIMARY KEY (assessment_id, asset_id),
    KEY ix_assessment_assets_asset (asset_id),
    CONSTRAINT fk_assessment_assets_product FOREIGN KEY (assessment_id, product_id)
        REFERENCES assessment_products (assessment_id, product_id) ON DELETE CASCADE,
    CONSTRAINT fk_assessment_assets_asset FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE RESTRICT
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- Testers: TriageX users (who may write drafts) or names of external people (shown
-- only).
CREATE TABLE assessment_testers (
    id            BIGINT       NOT NULL AUTO_INCREMENT,
    assessment_id BIGINT       NOT NULL,
    user_id       BIGINT       NULL,
    name          VARCHAR(128) NOT NULL DEFAULT '',
    PRIMARY KEY (id),
    UNIQUE KEY uq_assessment_testers_user (assessment_id, user_id),
    KEY ix_assessment_testers_user (user_id, assessment_id),
    CONSTRAINT fk_assessment_testers_assessment FOREIGN KEY (assessment_id) REFERENCES assessments (id) ON DELETE CASCADE,
    CONSTRAINT fk_assessment_testers_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT ck_assessment_testers_who CHECK ((user_id IS NULL) = (name <> ''))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- Findings being written; visible to the assessment's managers and testers only.
CREATE TABLE assessment_drafts (
    id            BIGINT          NOT NULL AUTO_INCREMENT,
    assessment_id BIGINT          NOT NULL,
    product_id    BIGINT          NOT NULL,
    asset_id      BIGINT          NOT NULL,
    -- The versions to report it in (JSON array of IDs); empty: the asset's default
    -- version.
    version_ids   JSON            NOT NULL,
    kind          VARCHAR(16)     NOT NULL,
    title         VARCHAR(512)    NOT NULL,
    description   MEDIUMTEXT      NOT NULL,
    remediation   MEDIUMTEXT      NOT NULL,
    -- JSON arrays: HTTP(S) URLs, CWE numbers.
    refs          JSON            NOT NULL,
    cwes          JSON            NOT NULL,
    -- A CVSS vector (scored by the server) or a severity chosen by hand.
    cvss_vector   VARCHAR(256)    NOT NULL DEFAULT '',
    cvss_version  VARCHAR(8)      NOT NULL DEFAULT '',
    cvss_score    DECIMAL(3, 1)   NULL,
    severity      VARCHAR(16)     NOT NULL,
    discovered_on DATE            NULL,
    revision      INT             NOT NULL DEFAULT 0,
    created_by    BIGINT          NOT NULL,
    updated_by    BIGINT          NOT NULL,
    created_at    DATETIME(6)     NOT NULL,
    updated_at    DATETIME(6)     NOT NULL,
    -- Set once published; a published draft is read-only.
    finding_id    BIGINT          NULL,
    published_by  BIGINT          NULL,
    published_at  DATETIME(6)     NULL,
    -- Deleted drafts stay as rows, like deleted assessments; published drafts are not
    -- deleted.
    deleted_at    DATETIME(6)     NULL,
    deleted_by    BIGINT          NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_assessment_drafts_finding (finding_id),
    KEY ix_assessment_drafts_assessment (assessment_id, published_at, id),
    KEY ix_assessment_drafts_product (product_id),
    CONSTRAINT fk_assessment_drafts_product FOREIGN KEY (assessment_id, product_id)
        REFERENCES assessment_products (assessment_id, product_id) ON DELETE RESTRICT,
    CONSTRAINT fk_assessment_drafts_asset FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE RESTRICT,
    CONSTRAINT fk_assessment_drafts_finding FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE RESTRICT,
    CONSTRAINT fk_assessment_drafts_created_by FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT fk_assessment_drafts_updated_by FOREIGN KEY (updated_by) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT fk_assessment_drafts_published_by FOREIGN KEY (published_by) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT ck_assessment_drafts_kind CHECK (kind IN ('vulnerability', 'weakness', 'misconfiguration', 'secret')),
    CONSTRAINT ck_assessment_drafts_severity CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    CONSTRAINT ck_assessment_drafts_cvss CHECK ((cvss_vector = '') = (cvss_score IS NULL) AND (cvss_vector = '') = (cvss_version = '')),
    CONSTRAINT ck_assessment_drafts_published CHECK (
        (finding_id IS NULL) = (published_at IS NULL) AND (finding_id IS NULL) = (published_by IS NULL)),
    CONSTRAINT ck_assessment_drafts_revision CHECK (revision >= 0),
    CONSTRAINT ck_assessment_drafts_deleted CHECK (
        (deleted_at IS NULL) = (deleted_by IS NULL) AND (deleted_at IS NULL OR finding_id IS NULL))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- What only manual findings have. The description, remediation, references, CWEs and
-- CVSS rating are the source's (finding_sources), as for scanner findings.
CREATE TABLE manual_findings (
    finding_id    BIGINT       NOT NULL,
    -- The finding's product (findings.product_id), for authorization and the
    -- assessment page.
    product_id    BIGINT       NOT NULL,
    -- The assessment it was published from; NULL for findings entered directly.
    assessment_id BIGINT       NULL,
    -- The finding's identity in manual scans (parser.Identity.ToolFingerprint,
    -- random): retests report the same source again.
    identity      CHAR(32)     NOT NULL,
    -- When the tester found it (the SLA starts at publication, first_seen_at).
    discovered_on DATE         NULL,
    created_by    BIGINT       NOT NULL,
    -- Edits of the content (title, description, ...) after publication.
    revision      INT          NOT NULL DEFAULT 0,
    created_at    DATETIME(6)  NOT NULL,
    updated_at    DATETIME(6)  NOT NULL,
    PRIMARY KEY (finding_id),
    KEY ix_manual_findings_assessment (assessment_id, product_id, finding_id),
    KEY ix_manual_findings_product (product_id),
    CONSTRAINT fk_manual_findings_finding FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE RESTRICT,
    CONSTRAINT fk_manual_findings_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE RESTRICT,
    CONSTRAINT fk_manual_findings_assessment FOREIGN KEY (assessment_id) REFERENCES assessments (id) ON DELETE RESTRICT,
    CONSTRAINT fk_manual_findings_created_by FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT ck_manual_findings_revision CHECK (revision >= 0)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- Retest results of manual findings, per version. "fixed" mitigates the occurrence,
-- "present" keeps it open or reopens it, both through a manual scan (scan_id).
CREATE TABLE finding_retests (
    id          BIGINT          NOT NULL AUTO_INCREMENT,
    finding_id  BIGINT          NOT NULL,
    product_id  BIGINT          NOT NULL,
    version_id  BIGINT          NOT NULL,
    result      VARCHAR(16)     NOT NULL,
    note        VARCHAR(4000)   NOT NULL DEFAULT '',
    scan_id     BIGINT          NOT NULL,
    created_by  BIGINT          NOT NULL,
    created_at  DATETIME(6)     NOT NULL,
    PRIMARY KEY (id),
    KEY ix_finding_retests_finding (finding_id, id),
    KEY ix_finding_retests_product (product_id),
    CONSTRAINT fk_finding_retests_finding FOREIGN KEY (finding_id) REFERENCES manual_findings (finding_id) ON DELETE RESTRICT,
    CONSTRAINT fk_finding_retests_version FOREIGN KEY (version_id) REFERENCES versions (id) ON DELETE RESTRICT,
    CONSTRAINT fk_finding_retests_scan FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE RESTRICT,
    CONSTRAINT fk_finding_retests_created_by FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT ck_finding_retests_result CHECK (result IN ('fixed', 'present'))
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- -----------------------------------------------------------------------------
-- Attachments
-- -----------------------------------------------------------------------------

-- Files on comments, triage decisions and proposals of a finding, on drafts and manual
-- findings (evidence), and on assessments (scope document, rules of engagement, report).
--
-- A file is uploaded first and is then pending: it belongs to its uploader and its finding,
-- but to no parent yet. A comment, decision or proposal of the same person on the same finding
-- binds it in its own transaction; pending files that nobody binds within a day are removed by
-- the attachment.cleanup job. Bound files never move to another parent, except that the files
-- of a draft become evidence of the finding it is published as.
--
-- The parents are nullable foreign keys rather than a type and an ID, so that the database
-- keeps the references intact.
--
-- A removed attachment keeps its row as a placeholder (name, size, hash, who removed it, why);
-- its file is deleted from storage after the removal commits, and storage_key becomes NULL
-- once it is gone. Files whose key is still set count against the product's storage quota
-- together with the reports.
CREATE TABLE attachments (
    id             BIGINT          NOT NULL AUTO_INCREMENT,
    -- Files of findings (pending or bound to the finding) have the finding and its product
    -- (findings.product_id), for the storage quota and the authorization of downloads
    -- without reading the finding first; files of drafts have the draft's product; files
    -- of assessments neither.
    finding_id     BIGINT          NULL,
    product_id     BIGINT          NULL,
    uploaded_by    BIGINT          NOT NULL,
    -- At most one parent; none while pending. A published draft's files are evidence of
    -- its finding and keep the draft as their origin.
    comment_id     BIGINT          NULL,
    decision_id    BIGINT          NULL,
    proposal_id    BIGINT          NULL,
    draft_id       BIGINT          NULL,
    assessment_id  BIGINT          NULL,
    -- Evidence of a manual finding (from its draft, or added later).
    evidence       BOOLEAN         NOT NULL DEFAULT FALSE,
    -- The file name as given (base name only, control characters removed): shown and
    -- offered as the download name, never used as a path.
    file_name      VARCHAR(255)    NOT NULL,
    -- Detected from the content (never taken from the client): image, pdf, text or
    -- archive, and the media type of the detected format.
    kind           VARCHAR(16)     NOT NULL,
    media_type     VARCHAR(64)     NOT NULL,
    size           BIGINT          NOT NULL,
    sha256         BINARY(32)      NOT NULL,
    -- Raster images only.
    image_width    INT             NULL,
    image_height   INT             NULL,
    -- NULL once the file is deleted from storage.
    storage_key    VARCHAR(255)    NULL,
    created_at     DATETIME(6)     NOT NULL,
    bound_at       DATETIME(6)     NULL,
    -- deleted: by its uploader, or with its comment; purged: by the security team,
    -- with a reason; expired: pending for longer than a day.
    removal        VARCHAR(16)     NULL,
    removed_at     DATETIME(6)     NULL,
    removed_by     BIGINT          NULL,
    removal_reason VARCHAR(1000)   NOT NULL DEFAULT '',
    PRIMARY KEY (id),
    UNIQUE KEY uq_attachments_storage_key (storage_key),
    KEY ix_attachments_finding (finding_id, id),
    KEY ix_attachments_comment (comment_id),
    KEY ix_attachments_decision (decision_id),
    KEY ix_attachments_proposal (proposal_id),
    -- Storage usage per product.
    KEY ix_attachments_product (product_id, storage_key),
    -- Pending files per person, and the cleanup of expired ones.
    KEY ix_attachments_pending (bound_at, removed_at, created_at),
    KEY ix_attachments_uploader (uploaded_by, bound_at, removed_at),
    -- Files left to delete after a removal.
    KEY ix_attachments_removed (removed_at, storage_key),
    KEY fk_attachments_removed_by (removed_by),
    KEY ix_attachments_draft (draft_id),
    KEY ix_attachments_assessment (assessment_id),
    CONSTRAINT fk_attachments_finding FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE RESTRICT,
    CONSTRAINT fk_attachments_product FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE RESTRICT,
    CONSTRAINT fk_attachments_uploaded_by FOREIGN KEY (uploaded_by) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT fk_attachments_comment FOREIGN KEY (comment_id) REFERENCES finding_comments (id) ON DELETE RESTRICT,
    CONSTRAINT fk_attachments_decision FOREIGN KEY (decision_id) REFERENCES triage_decisions (id) ON DELETE RESTRICT,
    CONSTRAINT fk_attachments_proposal FOREIGN KEY (proposal_id) REFERENCES triage_proposals (id) ON DELETE RESTRICT,
    CONSTRAINT fk_attachments_draft FOREIGN KEY (draft_id) REFERENCES assessment_drafts (id) ON DELETE RESTRICT,
    CONSTRAINT fk_attachments_assessment FOREIGN KEY (assessment_id) REFERENCES assessments (id) ON DELETE RESTRICT,
    CONSTRAINT fk_attachments_removed_by FOREIGN KEY (removed_by) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT ck_attachments_kind CHECK (kind IN ('image', 'pdf', 'text', 'archive')),
    CONSTRAINT ck_attachments_size CHECK (size > 0),
    CONSTRAINT ck_attachments_one_parent CHECK (
        (comment_id IS NOT NULL) + (decision_id IS NOT NULL) + (proposal_id IS NOT NULL) + evidence
        + (assessment_id IS NOT NULL) + (draft_id IS NOT NULL AND NOT evidence) <= 1),
    CONSTRAINT ck_attachments_bound CHECK (
        (bound_at IS NOT NULL) = ((comment_id IS NOT NULL) + (decision_id IS NOT NULL) + (proposal_id IS NOT NULL) + evidence
        + (assessment_id IS NOT NULL) + (draft_id IS NOT NULL AND NOT evidence) = 1)),
    CONSTRAINT ck_attachments_owner CHECK (
        (assessment_id IS NOT NULL AND finding_id IS NULL AND product_id IS NULL AND draft_id IS NULL)
        OR (assessment_id IS NULL AND draft_id IS NOT NULL AND NOT evidence AND finding_id IS NULL AND product_id IS NOT NULL)
        OR (assessment_id IS NULL AND (draft_id IS NULL OR evidence) AND finding_id IS NOT NULL AND product_id IS NOT NULL)),
    CONSTRAINT ck_attachments_image CHECK ((kind = 'image') = (image_width IS NOT NULL AND image_height IS NOT NULL)),
    CONSTRAINT ck_attachments_removal CHECK (
        (removal IS NULL AND removed_at IS NULL AND removed_by IS NULL AND removal_reason = '')
        OR (removal IN ('deleted', 'purged', 'expired') AND removed_at IS NOT NULL)),
    CONSTRAINT ck_attachments_purge_reason CHECK (removal <> 'purged' OR (removal_reason <> '' AND removed_by IS NOT NULL)),
    -- A file is deleted from storage only after its removal.
    CONSTRAINT ck_attachments_storage CHECK (storage_key IS NOT NULL OR removed_at IS NOT NULL)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_0900_ai_ci;

-- +goose Down
-- The circular references first; then every table in the reverse order of its creation.
ALTER TABLE triage_decisions DROP FOREIGN KEY fk_triage_decisions_proposal;
ALTER TABLE findings
    DROP FOREIGN KEY fk_findings_pending_proposal,
    DROP FOREIGN KEY fk_findings_decision;
ALTER TABLE assets DROP FOREIGN KEY fk_assets_default_version;
DROP TABLE attachments;
DROP TABLE finding_retests;
DROP TABLE manual_findings;
DROP TABLE assessment_drafts;
DROP TABLE assessment_testers;
DROP TABLE assessment_assets;
DROP TABLE assessment_products;
DROP TABLE assessments;
DROP TABLE risk_recompute;
DROP TABLE finding_risk;
DROP TABLE risk_policy;
DROP TABLE finding_intel;
DROP TABLE intel_state;
DROP TABLE epss_scores;
DROP TABLE kev_entries;
DROP TABLE intel_loads;
DROP TABLE license_policy;
DROP TABLE version_components;
DROP TABLE components;
DROP TABLE jira_issue_findings;
DROP TABLE jira_issues;
DROP TABLE jira_product_mappings;
DROP TABLE jira_connections;
DROP TABLE email_deliveries;
DROP TABLE notification_marks;
DROP TABLE notification_digest_items;
DROP TABLE notification_preferences;
DROP TABLE notifications;
DROP TABLE notification_outbox;
DROP TABLE metrics_compliance;
DROP TABLE metrics_instance_ttr;
DROP TABLE metrics_instance_daily;
DROP TABLE metrics_daily_ttr;
DROP TABLE metrics_daily;
DROP TABLE metrics_days;
DROP TABLE metrics_state;
DROP TABLE metrics_tools;
DROP TABLE metrics_severities;
DROP TABLE metrics_products;
DROP TABLE metrics_changes;
DROP TABLE sla_recompute;
DROP TABLE sla_policies;
DROP TABLE assignment_runs;
DROP TABLE asset_codeowners;
DROP TABLE scan_codeowners;
DROP TABLE assignment_rules;
DROP TABLE saved_filters;
DROP TABLE triage_policies;
DROP TABLE finding_events;
DROP TABLE finding_comments;
DROP TABLE held_mitigations;
DROP TABLE occurrence_sources;
DROP TABLE occurrences;
DROP TABLE finding_sources;
DROP TABLE triage_proposal_versions;
DROP TABLE triage_proposals;
DROP TABLE triage_decision_versions;
DROP TABLE triage_decisions;
DROP TABLE findings;
DROP TABLE upload_slots;
DROP TABLE scan_scopes;
DROP TABLE scan_targets;
DROP TABLE scans;
DROP TABLE audit_state;
DROP TABLE audit_events;
DROP TABLE oidc_group_mappings;
DROP TABLE role_assignments;
DROP TABLE asset_tags;
DROP TABLE product_tags;
DROP TABLE tags;
DROP TABLE versions;
DROP TABLE assets;
DROP TABLE products;
DROP TABLE oidc_logins;
DROP TABLE user_identities;
DROP TABLE mfa_challenges;
DROP TABLE user_recovery_codes;
DROP TABLE user_mfa_factors;
DROP TABLE login_throttle;
DROP TABLE api_tokens;
DROP TABLE sessions;
DROP TABLE users;
DROP TABLE teams;
DROP TABLE jobs;
DROP TABLE instance_settings;

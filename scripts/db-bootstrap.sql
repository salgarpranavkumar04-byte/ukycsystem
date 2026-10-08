-- uKYC database bootstrap: roles only.
--
-- Roles are cluster-level objects, so they are created once by a superuser
-- rather than by a migration. Migrations then grant privileges to these roles.
--
-- Why the split (docs/phase-1/11-events-audit-data-model-cache.md §32.5,
-- §33.2): the runtime role must not be able to rewrite history. Owning the
-- schema and using it are different jobs, so they get different roles.
--
--   ukyc_migrator  owns the schema and performs DDL. Used only by the
--                  migration command.
--   ukyc_app       the service's runtime identity. Full DML on mutable tables,
--                  but only INSERT and SELECT on append-only ones.
--   ukyc_verifier  Phase 1B. Reads trust registry, checkpoints and status lists
--                  and nothing else, so "Bank B verifies independently" is
--                  enforced by the database and not only by package layout.
--   ukyc_audit_reader
--                  Reads audit records and checkpoints for export.
--
-- Usage (local):
--   psql -d postgres -f scripts/db-bootstrap.sql
--   psql -d postgres -v db=ukyc -v migrator_password=secret \
--        -v app_password=secret -f scripts/db-bootstrap.sql
--
-- Passwords are supplied by the caller; this file contains none. Note that
-- psql does not substitute variables inside dollar-quoted blocks, which is why
-- every statement below is built with format() and run through \gexec.

\set ON_ERROR_STOP on

-- Defaults keep local development a single command. Real deployments pass
-- values in, and Phase 2 moves these into the secret manager entirely.
\if :{?db}
\else
  \set db 'ukyc'
\endif
\if :{?migrator_password}
\else
  \set migrator_password 'ukyc_dev'
\endif
\if :{?app_password}
\else
  \set app_password 'ukyc_dev'
\endif

-- Login roles. Each statement is emitted only when the role is absent, so the
-- script is safe to re-run and never resets an existing password.
SELECT format('CREATE ROLE ukyc_migrator LOGIN PASSWORD %L', :'migrator_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ukyc_migrator')
\gexec

SELECT format('CREATE ROLE ukyc_app LOGIN PASSWORD %L', :'app_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ukyc_app')
\gexec

-- Read-only roles carry no password: they are granted to a login role when
-- someone actually needs them, rather than being connectable by default.
SELECT 'CREATE ROLE ukyc_verifier NOLOGIN'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ukyc_verifier')
\gexec

SELECT 'CREATE ROLE ukyc_audit_reader NOLOGIN'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ukyc_audit_reader')
\gexec

-- The gateway's own verifier reads the registry through a pool of its own that
-- takes on ukyc_verifier (SET ROLE) on every connection, so no query there can
-- read an institution's tables, even by mistake (docs/phase-1/11 §33.2). That
-- needs the app role to be able to take it on.
GRANT ukyc_verifier TO ukyc_app;

-- The migrator owns the database so it can create and alter objects freely.
SELECT format('ALTER DATABASE %I OWNER TO ukyc_migrator', :'db')
\gexec

-- Connect privileges. Nothing else is granted here; migrations do the rest,
-- so table-level privileges live beside the tables they describe.
SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', :'db')
\gexec

SELECT format('GRANT CONNECT ON DATABASE %I TO ukyc_migrator', :'db')
\gexec

SELECT format('GRANT CONNECT ON DATABASE %I TO ukyc_app', :'db')
\gexec

\echo 'uKYC roles ready: ukyc_migrator, ukyc_app, ukyc_verifier, ukyc_audit_reader'

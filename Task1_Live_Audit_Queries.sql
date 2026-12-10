/*
Task 1 — Run these queries on the LIVE PostgreSQL DVD Rental server.
They return the actual catalog rows and server settings required for the audit.
No output is fabricated in the accompanying report because it was not supplied.
*/

-- 1. Roles and their security attributes (pg_roles).
SELECT rolname,
       rolsuper,
       rolinherit,
       rolcreaterole,
       rolcreatedb,
       rolcanlogin,
       rolreplication,
       rolbypassrls,
       rolconnlimit,
       rolvaliduntil
FROM pg_roles
ORDER BY rolname;

-- 2. Database-level ACL and connection settings (pg_database).
SELECT datname,
       datallowconn,
       datconnlimit,
       datistemplate,
       datacl
FROM pg_database
WHERE datname = current_database();

-- Effective database permissions for all login roles.
SELECT rolname,
       has_database_privilege(rolname, current_database(), 'CONNECT') AS can_connect,
       has_database_privilege(rolname, current_database(), 'CREATE') AS can_create,
       has_database_privilege(rolname, current_database(), 'TEMP') AS can_create_temp
FROM pg_roles
WHERE rolcanlogin
ORDER BY rolname;

-- 3. Table grants on the DVD Rental application tables.
SELECT grantee,
       table_schema,
       table_name,
       privilege_type,
       is_grantable
FROM information_schema.role_table_grants
WHERE table_schema = 'public'
  AND table_name IN ('customer', 'rental', 'payment', 'inventory', 'staff')
ORDER BY table_name, grantee, privilege_type;

-- 4. RLS state and pg_policy rows for public tables.
-- Tables without a policy still appear, with NULL policy columns.
SELECT n.nspname AS schema_name,
       c.relname AS table_name,
       c.relrowsecurity AS rls_enabled,
       c.relforcerowsecurity AS rls_forced,
       p.polname AS policy_name,
       p.polcmd AS policy_command,
       ARRAY(
           SELECT CASE
                    WHEN role_item.role_oid = 0::oid THEN 'PUBLIC'
                    ELSE role_data.rolname
                  END
           FROM unnest(p.polroles) AS role_item(role_oid)
           LEFT JOIN pg_roles AS role_data
             ON role_data.oid = role_item.role_oid
       ) AS policy_roles,
       pg_get_expr(p.polqual, p.polrelid) AS using_expression,
       pg_get_expr(p.polwithcheck, p.polrelid) AS check_expression
FROM pg_class AS c
JOIN pg_namespace AS n
  ON n.oid = c.relnamespace
LEFT JOIN pg_policy AS p
  ON p.polrelid = c.oid
WHERE c.relkind IN ('r', 'p')
  AND n.nspname = 'public'
ORDER BY c.relname, p.polname;

-- 5. Live server settings. Each SHOW statement returns its own result.
SHOW password_encryption;
SHOW ssl;
SHOW ssl_min_protocol_version;
SHOW max_connections;
SHOW listen_addresses;
SHOW log_connections;
SHOW log_disconnections;
SHOW hba_file;
SHOW config_file;

-- 6. Optional: connection-related role settings.
SELECT rolname,
       rolconnlimit,
       rolvaliduntil,
       rolcanlogin,
       rolsuper,
       rolbypassrls
FROM pg_roles
WHERE rolcanlogin
ORDER BY rolname;

-- 7. Optional: count the three main data tables on the live database.
SELECT 'customer' AS table_name, COUNT(*) AS row_count FROM public.customer
UNION ALL
SELECT 'rental', COUNT(*) FROM public.rental
UNION ALL
SELECT 'payment', COUNT(*) FROM public.payment;

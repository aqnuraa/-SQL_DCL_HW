/*
Tasks 2-3: PostgreSQL DCL, role membership, and row-level security
Database: the database to which this script is connected (no hardcoded DB name)

Run as a database administrator/superuser that can create roles, grant privileges,
ALTER the DVD Rental tables, and SET ROLE for the demonstrations. Replace the
example rentalpassword before using this script outside a disposable assignment DB.

The script is designed to be rerunnable. Test INSERT/UPDATE statements are rolled
back so they do not leave test rental rows or changes in the database.
*/

/* ================================================================
   TASK 2 — STEP 1. Create the login user and test denied access
   ================================================================ */

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rentaluser') THEN
        EXECUTE format(
            'CREATE USER %I WITH PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT NOREPLICATION NOBYPASSRLS',
            'rentaluser', 'rentalpassword'
        );
    ELSE
        EXECUTE format(
            'ALTER USER %I WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT NOREPLICATION NOBYPASSRLS',
            'rentaluser', 'rentalpassword'
        );
    END IF;

    -- Use the database to which this session is connected.
    EXECUTE format(
        'REVOKE ALL PRIVILEGES ON DATABASE %I FROM %I',
        current_database(), 'rentaluser'
    );
    EXECUTE format(
        'GRANT CONNECT ON DATABASE %I TO %I',
        current_database(), 'rentaluser'
    );

    -- Normalize privileges left by an earlier run of this exercise. This is
    -- necessary so the Step 1 denied-access demonstration also works on reruns.
    EXECUTE 'REVOKE ALL PRIVILEGES ON TABLE public.customer FROM rentaluser';
    EXECUTE 'REVOKE ALL PRIVILEGES ON TABLE public.payment FROM rentaluser';

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rental') THEN
        EXECUTE 'REVOKE rental FROM rentaluser';
    END IF;
END
$$;

-- Expected result: a NOTICE reporting permission denied on public.customer.
SET ROLE rentaluser;
DO $$
BEGIN
    PERFORM customer_id FROM public.customer LIMIT 1;
    RAISE EXCEPTION 'Test failed: rentaluser unexpectedly read public.customer before the grant';
EXCEPTION
    WHEN insufficient_privilege THEN
        RAISE NOTICE 'Expected result (Step 1): SELECT on public.customer is denied: %', SQLERRM;
END
$$;
RESET ROLE;


/* ================================================================
   TASK 2 — STEP 2. Grant SELECT on customer and test permissions
   ================================================================ */

GRANT USAGE ON SCHEMA public TO rentaluser;
GRANT SELECT ON TABLE public.customer TO rentaluser;

SET ROLE rentaluser;

-- Expected result: customer rows are displayed.
SELECT customer_id, first_name, last_name
FROM public.customer
ORDER BY customer_id
LIMIT 10;

-- Expected result: a NOTICE reporting permission denied on public.payment.
DO $$
BEGIN
    PERFORM payment_id FROM public.payment LIMIT 1;
    RAISE EXCEPTION 'Test failed: rentaluser unexpectedly read public.payment';
EXCEPTION
    WHEN insufficient_privilege THEN
        RAISE NOTICE 'Expected result (Step 2): SELECT on public.payment is denied: %', SQLERRM;
END
$$;

RESET ROLE;


/* ================================================================
   TASK 2 — STEP 3. Create the NOLOGIN group role and verify membership
   ================================================================ */

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rental') THEN
        CREATE ROLE rental NOLOGIN;
    ELSE
        ALTER ROLE rental NOLOGIN;
    END IF;
END
$$;

GRANT rental TO rentaluser;
GRANT USAGE ON SCHEMA public TO rental;

-- Verify that rentaluser is a member of rental and inherits its privileges.
SELECT member_role.rolname AS member_role,
       granted_role.rolname AS granted_role,
       pg_has_role(member_role.rolname, granted_role.rolname, 'MEMBER') AS is_member,
       member_role.rolinherit AS member_inherits_privileges
FROM pg_auth_members AS membership
JOIN pg_roles AS member_role
  ON member_role.oid = membership.member
JOIN pg_roles AS granted_role
  ON granted_role.oid = membership.roleid
WHERE member_role.rolname = 'rentaluser'
  AND granted_role.rolname = 'rental';


/* ================================================================
   TASK 2 — STEP 4. Grant only the columns needed for rental work
   ================================================================ */

-- RLS is enabled before this test so the script also works on a second run,
-- after Task 3 has already enabled FORCE ROW LEVEL SECURITY. The staff policy
-- is scoped to the rental group and does not apply to client_* customer roles.
ALTER TABLE public.rental ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.rental FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rental_staff_access ON public.rental;
CREATE POLICY rental_staff_access
ON public.rental
FOR ALL
TO rental
USING (TRUE)
WITH CHECK (TRUE);

-- Least-privilege access for the INSERT...SELECT sources and UPDATE predicate.
GRANT SELECT (customer_id) ON TABLE public.customer TO rental;
GRANT SELECT (inventory_id) ON TABLE public.inventory TO rental;
GRANT SELECT (staff_id) ON TABLE public.staff TO rental;
GRANT SELECT (rental_id, return_date) ON TABLE public.rental TO rental;
GRANT INSERT ON TABLE public.rental TO rental;
GRANT UPDATE (return_date) ON TABLE public.rental TO rental;
GRANT USAGE, SELECT ON SEQUENCE public.rental_rental_id_seq TO rental;

-- Verify the exact privileges used by the statements below.
SELECT has_column_privilege('rentaluser', 'public.customer', 'customer_id', 'SELECT') AS can_read_customer_id,
       has_column_privilege('rentaluser', 'public.inventory', 'inventory_id', 'SELECT') AS can_read_inventory_id,
       has_column_privilege('rentaluser', 'public.staff', 'staff_id', 'SELECT') AS can_read_staff_id,
       has_column_privilege('rentaluser', 'public.rental', 'rental_id', 'SELECT') AS can_read_rental_id,
       has_table_privilege('rentaluser', 'public.rental', 'INSERT') AS can_insert_rental,
       has_column_privilege('rentaluser', 'public.rental', 'return_date', 'UPDATE') AS can_update_return_date;

SET ROLE rentaluser;

-- Expected result: DELETE is denied because the rental group was not granted DELETE.
DO $$
BEGIN
    DELETE FROM public.rental
    WHERE rental_id = (SELECT MIN(rental_id) FROM public.rental);

    RAISE EXCEPTION 'Test failed: rentaluser unexpectedly deleted a rental row';
EXCEPTION
    WHEN insufficient_privilege THEN
        RAISE NOTICE 'Expected result (Step 4): DELETE on public.rental is denied: %', SQLERRM;
END
$$;

-- Test INSERT using SELECT from all required source tables. ROLLBACK preserves data.
BEGIN;
INSERT INTO public.rental
    (rental_date, inventory_id, customer_id, return_date, staff_id)
SELECT CURRENT_TIMESTAMP,
       inventory_source.inventory_id,
       customer_source.customer_id,
       CURRENT_TIMESTAMP + INTERVAL '3 days',
       staff_source.staff_id
FROM (SELECT inventory_id FROM public.inventory ORDER BY inventory_id LIMIT 1) AS inventory_source
CROSS JOIN (SELECT customer_id FROM public.customer ORDER BY customer_id LIMIT 1) AS customer_source
CROSS JOIN (SELECT staff_id FROM public.staff ORDER BY staff_id LIMIT 1) AS staff_source
RETURNING rental_id, rental_date, inventory_id, customer_id, staff_id;
ROLLBACK;

-- Test UPDATE; rental_id is readable for the WHERE subquery and return_date
-- is readable for RETURNING. ROLLBACK preserves the original value.
BEGIN;
UPDATE public.rental
SET return_date = CURRENT_TIMESTAMP
WHERE rental_id = (SELECT MIN(rental_id) FROM public.rental)
RETURNING rental_id, return_date;
ROLLBACK;

RESET ROLE;


/* ================================================================
   TASK 2 — STEP 5. Revoke INSERT, prove UPDATE still works
   ================================================================ */

REVOKE INSERT ON TABLE public.rental FROM rental;

-- INSERT should now be false, while the column-level UPDATE privilege remains true.
SELECT has_table_privilege('rentaluser', 'public.rental', 'INSERT') AS can_insert_after_revoke,
       has_column_privilege('rentaluser', 'public.rental', 'return_date', 'UPDATE') AS can_update_return_date_after_revoke;

SET ROLE rentaluser;

-- Expected result: a NOTICE reporting that INSERT is denied after the REVOKE.
DO $$
BEGIN
    INSERT INTO public.rental
        (rental_date, inventory_id, customer_id, return_date, staff_id)
    SELECT CURRENT_TIMESTAMP,
           inventory_source.inventory_id,
           customer_source.customer_id,
           CURRENT_TIMESTAMP + INTERVAL '3 days',
           staff_source.staff_id
    FROM (SELECT inventory_id FROM public.inventory ORDER BY inventory_id LIMIT 1) AS inventory_source
    CROSS JOIN (SELECT customer_id FROM public.customer ORDER BY customer_id LIMIT 1) AS customer_source
    CROSS JOIN (SELECT staff_id FROM public.staff ORDER BY staff_id LIMIT 1) AS staff_source;

    RAISE EXCEPTION 'Test failed: INSERT unexpectedly succeeded after its privilege was revoked';
EXCEPTION
    WHEN insufficient_privilege THEN
        RAISE NOTICE 'Expected result (Step 5): INSERT is denied after REVOKE: %', SQLERRM;
END
$$;

-- UPDATE must still work after INSERT was revoked. ROLLBACK avoids changing data.
BEGIN;
UPDATE public.rental
SET return_date = CURRENT_TIMESTAMP
WHERE rental_id = (SELECT MIN(rental_id) FROM public.rental)
RETURNING rental_id, return_date;
ROLLBACK;

RESET ROLE;


/* ================================================================
   TASK 3 — Create the security schema, customer mapping, and RLS policies
   ================================================================ */

CREATE SCHEMA IF NOT EXISTS security;
REVOKE ALL ON SCHEMA security FROM PUBLIC;

CREATE TABLE IF NOT EXISTS security.customer_role_map
(
    role_name NAME PRIMARY KEY,
    customer_id INTEGER NOT NULL UNIQUE
        REFERENCES public.customer(customer_id)
);
REVOKE ALL ON TABLE security.customer_role_map FROM PUBLIC;

-- Select a customer dynamically (no hardcoded customer ID) who has both
-- rental and payment history, then create/map a dedicated login role.
DO $$
DECLARE
    selected_customer_id INTEGER;
    generated_role NAME;
BEGIN
    SELECT c.customer_id
    INTO selected_customer_id
    FROM public.customer AS c
    WHERE EXISTS (
        SELECT 1
        FROM public.rental AS r
        WHERE r.customer_id = c.customer_id
    )
      AND EXISTS (
        SELECT 1
        FROM public.payment AS p
        WHERE p.customer_id = c.customer_id
    )
    ORDER BY c.customer_id
    LIMIT 1;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'No customer with both rental and payment history exists';
    END IF;

    generated_role := ('client_' || selected_customer_id::TEXT)::NAME;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = generated_role) THEN
        EXECUTE format(
            'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS',
            generated_role
        );
    ELSE
        EXECUTE format(
            'ALTER ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS',
            generated_role
        );
    END IF;

    -- The role is created without a password. Set a SCRAM password or configure
    -- certificate authentication before allowing a direct remote client login.
    -- This exercise demonstrates the role through SET ROLE below.

    -- Remove any mapping left by an earlier version of this exercise (which
    -- used client_first_last role names) or a stale row for this generated role.
    -- The associated old login role is left in place but has no customer mapping.
    DELETE FROM security.customer_role_map
    WHERE role_name = generated_role
       OR customer_id = selected_customer_id;

    INSERT INTO security.customer_role_map(role_name, customer_id)
    VALUES (generated_role, selected_customer_id);
END
$$;

-- This SECURITY DEFINER function reads only the protected role/customer map.
-- search_path is fixed to trusted schemas to prevent object-shadowing attacks.
CREATE OR REPLACE FUNCTION security.current_customer_id()
RETURNS INTEGER
LANGUAGE SQL
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, security
AS $$
    SELECT mapping.customer_id
    FROM security.customer_role_map AS mapping
    WHERE mapping.role_name::TEXT =
          COALESCE(NULLIF(current_setting('role', TRUE), 'none'), session_user)
$$;

REVOKE ALL ON FUNCTION security.current_customer_id() FROM PUBLIC;

-- Give each mapped customer role only the schema/function and row-filtered reads.
DO $$
DECLARE
    client_record RECORD;
BEGIN
    FOR client_record IN
        SELECT role_name
        FROM security.customer_role_map
        ORDER BY role_name
    LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA public, security TO %I', client_record.role_name);
        EXECUTE format('GRANT SELECT ON TABLE public.rental, public.payment TO %I', client_record.role_name);
        EXECUTE format(
            'GRANT EXECUTE ON FUNCTION security.current_customer_id() TO %I',
            client_record.role_name
        );
    END LOOP;
END
$$;

-- FORCE also subjects the table owner to RLS (unless it is a superuser or has
-- BYPASSRLS). The separate rental_staff_access policy is explicitly TO rental.
ALTER TABLE public.rental ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.rental FORCE ROW LEVEL SECURITY;
ALTER TABLE public.payment ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.payment FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS customer_own_rentals ON public.rental;
DROP POLICY IF EXISTS customer_own_payments ON public.payment;

-- Build a role list from the mapping table. Customer policies apply ONLY to
-- mapped client_* roles; they do not accidentally filter the rental staff group.
DO $$
DECLARE
    client_role_list TEXT;
BEGIN
    SELECT string_agg(format('%I', role_name), ', ' ORDER BY role_name)
    INTO client_role_list
    FROM security.customer_role_map;

    IF client_role_list IS NULL THEN
        RAISE EXCEPTION 'No customer roles are present in security.customer_role_map';
    END IF;

    EXECUTE format(
        'CREATE POLICY customer_own_rentals ON public.rental FOR SELECT TO %s USING (customer_id = security.current_customer_id())',
        client_role_list
    );

    EXECUTE format(
        'CREATE POLICY customer_own_payments ON public.payment FOR SELECT TO %s USING (customer_id = security.current_customer_id())',
        client_role_list
    );
END
$$;

-- Display the generated role, its mapped customer, and the row counts for context.
SELECT mapping.role_name,
       mapping.customer_id,
       customer.first_name,
       customer.last_name,
       (SELECT COUNT(*) FROM public.rental AS rental_row
        WHERE rental_row.customer_id = mapping.customer_id) AS rental_count,
       (SELECT COUNT(*) FROM public.payment AS payment_row
        WHERE payment_row.customer_id = mapping.customer_id) AS payment_count
FROM security.customer_role_map AS mapping
JOIN public.customer AS customer
  ON customer.customer_id = mapping.customer_id
ORDER BY mapping.role_name;

-- Verify policy scope and expressions. rental_staff_access should list rental;
-- customer_own_* policies should list only client_* roles, not PUBLIC.
SELECT schemaname,
       tablename,
       policyname,
       roles,
       cmd,
       qual,
       with_check
FROM pg_policies
WHERE schemaname = 'public'
  AND tablename IN ('rental', 'payment')
ORDER BY tablename, policyname;


/* ================================================================
   TASK 3 — Demonstrate customer isolation by SET ROLE
   ================================================================ */

-- Select the dynamically-created client role from the map and switch to it.
-- Run the following SELECT statements before RESET ROLE.
DO $$
DECLARE
    mapped_client_role NAME;
BEGIN
    SELECT role_name
    INTO mapped_client_role
    FROM security.customer_role_map
    ORDER BY role_name
    LIMIT 1;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'No client role is available to test';
    END IF;

    EXECUTE format('SET ROLE %I', mapped_client_role);
END
$$;

-- The active role and function result should identify the mapped customer.
SELECT session_user AS original_login,
       current_user AS active_client_role,
       security.current_customer_id() AS mapped_customer_id;

-- These counts should show only the selected customer's rows.
SELECT COUNT(*) AS visible_rental_rows
FROM public.rental;

SELECT COUNT(*) AS visible_payment_rows
FROM public.payment;

-- Both queries must return ZERO ROWS: RLS silently hides other customers' records.
SELECT rental_id, customer_id, rental_date
FROM public.rental
WHERE customer_id <> security.current_customer_id()
ORDER BY rental_id;

SELECT payment_id, customer_id, amount, payment_date
FROM public.payment
WHERE customer_id <> security.current_customer_id()
ORDER BY payment_id;

RESET ROLE;

-- Final checks: FORCE RLS flags and role-level bypass flags.
SELECT n.nspname AS schema_name,
       c.relname AS table_name,
       c.relrowsecurity AS rls_enabled,
       c.relforcerowsecurity AS rls_forced
FROM pg_class AS c
JOIN pg_namespace AS n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relname IN ('rental', 'payment')
ORDER BY c.relname;

SELECT rolname, rolsuper, rolbypassrls, rolcanlogin, rolinherit
FROM pg_roles
WHERE rolname IN ('rentaluser', 'rental')
   OR rolname IN (SELECT role_name::TEXT FROM security.customer_role_map)
ORDER BY rolname;

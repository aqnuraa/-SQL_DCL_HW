CREATE ROLE rentaluser LOGIN PASSWORD 'rentalpassword'
NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT NOREPLICATION NOBYPASSRLS;

GRANT CONNECT ON DATABASE dvdrental TO rentaluser;

REVOKE ALL PRIVILEGES ON DATABASE dvdrental FROM rentaluser;
GRANT CONNECT ON DATABASE dvdrental TO rentaluser;

GRANT USAGE ON SCHEMA public TO rentaluser;
GRANT SELECT ON TABLE public.customer TO rentaluser;

SET ROLE rentaluser;

SELECT *
FROM public.customer
ORDER BY customer_id;

RESET ROLE;

CREATE ROLE rental NOLOGIN;

GRANT rental TO rentaluser;
GRANT USAGE ON SCHEMA public TO rental;
GRANT INSERT, UPDATE ON TABLE public.rental TO rental;

GRANT USAGE, SELECT ON SEQUENCE public.rental_rental_id_seq TO rental;

SELECT has_table_privilege('rentaluser', 'public.rental', 'INSERT') AS can_insert,
       has_table_privilege('rentaluser', 'public.rental', 'UPDATE') AS can_update;

SET ROLE rentaluser;

BEGIN;

INSERT INTO public.rental
    (rental_date, inventory_id, customer_id, return_date, staff_id)
SELECT CURRENT_TIMESTAMP,
       i.inventory_id,
       c.customer_id,
       CURRENT_TIMESTAMP + INTERVAL '3 days',
       s.staff_id
FROM (SELECT inventory_id FROM public.inventory ORDER BY inventory_id LIMIT 1) AS i
CROSS JOIN (SELECT customer_id FROM public.customer ORDER BY customer_id LIMIT 1) AS c
CROSS JOIN (SELECT staff_id FROM public.staff ORDER BY staff_id LIMIT 1) AS s
RETURNING rental_id, rental_date, inventory_id, customer_id, staff_id;

ROLLBACK;

BEGIN;

UPDATE public.rental
SET return_date = CURRENT_TIMESTAMP
WHERE rental_id = (SELECT MIN(rental_id) FROM public.rental)
RETURNING rental_id, return_date;

ROLLBACK;

RESET ROLE;

REVOKE INSERT ON TABLE public.rental FROM rental;

SELECT has_table_privilege('rentaluser', 'public.rental', 'INSERT') AS can_insert,
       has_table_privilege('rentaluser', 'public.rental', 'UPDATE') AS can_update;

SET ROLE rentaluser;

DO $$
BEGIN
    INSERT INTO public.rental
        (rental_date, inventory_id, customer_id, return_date, staff_id)
    SELECT CURRENT_TIMESTAMP,
           i.inventory_id,
           c.customer_id,
           CURRENT_TIMESTAMP + INTERVAL '3 days',
           s.staff_id
    FROM (SELECT inventory_id FROM public.inventory ORDER BY inventory_id LIMIT 1) AS i
    CROSS JOIN (SELECT customer_id FROM public.customer ORDER BY customer_id LIMIT 1) AS c
    CROSS JOIN (SELECT staff_id FROM public.staff ORDER BY staff_id LIMIT 1) AS s;

    RAISE EXCEPTION 'INSERT unexpectedly succeeded';
EXCEPTION
    WHEN insufficient_privilege THEN
        RAISE NOTICE 'Expected result: INSERT denied - %', SQLERRM;
END
$$;

RESET ROLE;

CREATE SCHEMA security;

REVOKE ALL ON SCHEMA security FROM PUBLIC;

CREATE TABLE security.customer_role_map
(
    role_name NAME PRIMARY KEY,
    customer_id INTEGER NOT NULL UNIQUE
        REFERENCES public.customer(customer_id)
);

REVOKE ALL ON security.customer_role_map FROM PUBLIC;

DO $$
DECLARE
    selected_customer RECORD;
    generated_role NAME;
BEGIN
    SELECT c.customer_id, c.first_name, c.last_name
    INTO selected_customer
    FROM public.customer AS c
    WHERE EXISTS
        (SELECT 1 FROM public.rental AS r
         WHERE r.customer_id = c.customer_id)
      AND EXISTS
        (SELECT 1 FROM public.payment AS p
         WHERE p.customer_id = c.customer_id)
    ORDER BY c.customer_id
    LIMIT 1;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'No customer with rental and payment history exists';
    END IF;

    generated_role :=
        ('client_' ||
         lower(regexp_replace(trim(selected_customer.first_name),
                              '[^A-Za-z0-9]+', '_', 'g')) ||
         '_' ||
         lower(regexp_replace(trim(selected_customer.last_name),
                              '[^A-Za-z0-9]+', '_', 'g')))::NAME;

    IF NOT EXISTS
        (SELECT 1 FROM pg_roles WHERE rolname = generated_role) THEN
        EXECUTE format(
            'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS',
            generated_role
        );
    END IF;

    INSERT INTO security.customer_role_map(role_name, customer_id)
    VALUES (generated_role, selected_customer.customer_id)
    ON CONFLICT (role_name)
    DO UPDATE SET customer_id = EXCLUDED.customer_id;
END
$$;

CREATE OR REPLACE FUNCTION security.current_customer_id()
RETURNS INTEGER
LANGUAGE SQL
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, security
AS $$
    SELECT m.customer_id
    FROM security.customer_role_map AS m
    WHERE m.role_name::TEXT =
        CASE
            WHEN current_setting('role', TRUE) IS NULL
              OR current_setting('role', TRUE) = 'none'
            THEN session_user
            ELSE current_setting('role', TRUE)
        END
$$;

REVOKE ALL ON FUNCTION security.current_customer_id() FROM PUBLIC;

DO $$
DECLARE
    customer_role NAME;
BEGIN
    SELECT role_name
    INTO customer_role
    FROM security.customer_role_map
    ORDER BY role_name
    LIMIT 1;

    EXECUTE format('GRANT USAGE ON SCHEMA public, security TO %I', customer_role);
    EXECUTE format('GRANT SELECT ON public.rental, public.payment TO %I', customer_role);
    EXECUTE format(
        'GRANT EXECUTE ON FUNCTION security.current_customer_id() TO %I',
        customer_role
    );
END
$$;

ALTER TABLE public.rental ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.rental FORCE ROW LEVEL SECURITY;

ALTER TABLE public.payment ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.payment FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS customer_own_rentals ON public.rental;

CREATE POLICY customer_own_rentals
ON public.rental
FOR SELECT
USING (customer_id = security.current_customer_id());

DROP POLICY IF EXISTS customer_own_payments ON public.payment;

CREATE POLICY customer_own_payments
ON public.payment
FOR SELECT
USING (customer_id = security.current_customer_id());

SELECT m.role_name,
       m.customer_id,
       c.first_name,
       c.last_name,
       (SELECT COUNT(*)
        FROM public.rental AS r
        WHERE r.customer_id = m.customer_id) AS rental_count,
       (SELECT COUNT(*)
        FROM public.payment AS p
        WHERE p.customer_id = m.customer_id) AS payment_count
FROM security.customer_role_map AS m
JOIN public.customer AS c
    ON c.customer_id = m.customer_id;

SELECT schemaname, tablename, policyname, roles, cmd, qual
FROM pg_policies
WHERE schemaname = 'public'
  AND tablename IN ('rental', 'payment')
ORDER BY tablename, policyname;

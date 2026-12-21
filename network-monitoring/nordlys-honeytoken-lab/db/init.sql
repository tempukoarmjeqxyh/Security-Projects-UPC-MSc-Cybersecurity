-- Nordlys Logistics customer database (lab only — every row is fictional).
-- Honeytoken: the table payment_cards_backup. No application ever reads it,
-- so any SELECT by the app account fires an alert via pg_notify.

CREATE ROLE app LOGIN PASSWORD 'Nl-app-7Qx2!pg';

CREATE TABLE admin_credentials (
  id serial PRIMARY KEY,
  username text NOT NULL,
  password text NOT NULL
);

INSERT INTO admin_credentials (username, password) VALUES
  ('Luffy', 'B62xg1rVKap9Np0Mh7Pz');

CREATE TABLE customers (
    id      serial PRIMARY KEY,
    company text NOT NULL,
    contact text NOT NULL,
    email   text NOT NULL,
    city    text NOT NULL
);

INSERT INTO customers (company, contact, email, city) VALUES
  ('Ferros Catalans SL',    'Marta Puig',     'mpuig@ferroscat.example',      'Badalona'),
  ('Iberfruta Export',      'Jordi Soler',    'jsoler@iberfruta.example',     'Lleida'),
  ('Textil Maresme',        'Anna Vidal',     'avidal@textilmaresme.example', 'Mataró'),
  ('Nordic Wood Import',    'Lars Vinther',   'lars.vinther@nordlys-billing.example', 'Aarhus'),  -- honey record: we own this mailbox
  ('Ceràmica del Vallès',   'Pau Ferrer',     'pferrer@ceramvalles.example',  'Sabadell');

CREATE TABLE payment_cards_backup (
    customer_id int REFERENCES customers(id),
    card_holder text,
    card_number text,
    expiry      text
);

-- Luhn-valid but fictional numbers.
INSERT INTO payment_cards_backup VALUES
  (1, 'MARTA PUIG',   '4929 3815 0627 4418', '09/28'),
  (2, 'JORDI SOLER',  '5412 7534 9821 0066', '03/27'),
  (4, 'LARS VINTHER', '4716 0283 5517 9324', '11/29');

-- Tripwire (named like ordinary PCI audit logging, since attackers can list functions and policies): called once per row read; identical payloads in one transaction
-- are collapsed by Postgres, so one query = one notification.
CREATE FUNCTION pci_access_audit(tbl text) RETURNS boolean
LANGUAGE plpgsql VOLATILE AS $$
BEGIN
  PERFORM pg_notify('pci_audit', json_build_object(
      'table',   tbl,
      'db_user', session_user,
      'client',  coalesce(host(inet_client_addr()), 'local'),
      'query',   left(current_query(), 300),
      -- same format as session_id in the Postgres log, so alert and query line up
      'session', (SELECT to_hex(trunc(extract(epoch FROM backend_start))::bigint) || '.' || to_hex(pid)
                  FROM pg_stat_activity WHERE pid = pg_backend_pid()))::text);
  RETURN true;
END $$;

-- Row-level security keeps it a normal-looking TABLE (shows in \dt),
-- unlike a view, while still running our function on every read by app.
ALTER TABLE payment_cards_backup ENABLE ROW LEVEL SECURITY;
CREATE POLICY pci_read_audit ON payment_cards_backup
  FOR SELECT TO app USING (pci_access_audit('payment_cards_backup'));

-- app may read normal tables + the level-4 credential row; honey SELECT still trips RLS.
GRANT SELECT ON customers, payment_cards_backup, admin_credentials TO app;

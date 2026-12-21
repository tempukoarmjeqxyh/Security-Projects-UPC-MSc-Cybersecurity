-- Credentials database. Runs on its own container for lvl5 (172.30.0.50

CREATE TABLE admin_credentials (
    id       serial PRIMARY KEY,
    username text NOT NULL,
    password text NOT NULL
);

INSERT INTO admin_credentials (username, password) VALUES
  ('Zoro', 'eGkJop9kVDiKWcfdXXh6');


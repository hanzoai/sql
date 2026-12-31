CREATE EXTENSION zap_tam;

-- Verify access method registration and GUCs
SELECT amname, amtype FROM pg_am WHERE amname = 'zapdb';
SHOW zap_tam.quasar_replication;

-- Create a table USING zapdb and verify ZERO TOAST table
CREATE TABLE zap_items (
    id int,
    tag text,
    amount bigint,
    ratio double precision,
    payload text
) USING zapdb;

SELECT relname, reltoastrelid = 0 AS zero_toast
  FROM pg_class
 WHERE relname = 'zap_items';

-- Insert scalars, NULLs, and a 2 MiB inline payload (stored with zero TOAST)
INSERT INTO zap_items VALUES
  (1, 'alpha', 10000000000, 1.5, repeat('ZAP!', 524288)),
  (2, 'beta', NULL, 2.25, 'short'),
  (3, NULL, -42, 0.0, '');

SELECT id, tag, amount, ratio, length(payload) AS len, substr(payload, 1, 8) AS head
  FROM zap_items
 ORDER BY id;

-- Update scalar and inline multi-MiB payload
UPDATE zap_items
   SET tag = 'alpha-v2',
       amount = amount + 5,
       payload = repeat('HANZO!', 350000)
 WHERE id = 1;

SELECT id, tag, amount, length(payload) AS len, substr(payload, 1, 6) AS head
  FROM zap_items
 ORDER BY id;

-- Delete a row
DELETE FROM zap_items WHERE id = 3;

SELECT id, tag, amount FROM zap_items ORDER BY id;

-- MVCC rollback visibility: uncommitted INSERT, UPDATE, and DELETE must roll back cleanly
BEGIN;
INSERT INTO zap_items VALUES (4, 'uncommitted', 999, 3.5, 'temp');
UPDATE zap_items SET tag = 'rolled-back' WHERE id = 2;
DELETE FROM zap_items WHERE id = 1;
SELECT id, tag, amount FROM zap_items ORDER BY id;
ROLLBACK;

-- After ROLLBACK, original committed rows must be intact
SELECT id, tag, amount FROM zap_items ORDER BY id;

-- MVCC SAVEPOINT / ROLLBACK TO SAVEPOINT + COMMIT
BEGIN;
INSERT INTO zap_items VALUES (5, 'kept', 55, 1.0, 'ok');
SAVEPOINT sp1;
INSERT INTO zap_items VALUES (6, 'dropped', 66, 2.0, 'nope');
ROLLBACK TO SAVEPOINT sp1;
COMMIT;

SELECT id, tag, amount FROM zap_items ORDER BY id;

-- Secondary B-tree index creation and index lookup
CREATE INDEX zap_items_id_idx ON zap_items (id);
SET enable_seqscan = off;
SELECT id, tag, amount FROM zap_items WHERE id = 2;
RESET enable_seqscan;

-- VACUUM, ANALYZE, and schema evolution (ADD / DROP COLUMN)
VACUUM zap_items;
ANALYZE zap_items;

ALTER TABLE zap_items ADD COLUMN extra int DEFAULT 99;
ALTER TABLE zap_items DROP COLUMN ratio;
INSERT INTO zap_items (id, tag, amount, payload, extra)
VALUES (7, 'evolved', 77, 'delta', 123);

SELECT id, tag, amount, extra FROM zap_items ORDER BY id;

-- TRUNCATE
TRUNCATE zap_items;
SELECT count(*) FROM zap_items;

DROP TABLE zap_items;
DROP EXTENSION zap_tam;

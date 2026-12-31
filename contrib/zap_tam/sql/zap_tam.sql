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

-- Update scalar and inline multi-MiB payload (atomic xmax expiration + new version)
UPDATE zap_items
   SET tag = 'alpha-v2',
       amount = amount + 5,
       payload = repeat('HANZO!', 350000)
 WHERE id = 1;

SELECT id, tag, amount, length(payload) AS len, substr(payload, 1, 6) AS head
  FROM zap_items
 ORDER BY id;

-- Delete a row (atomic xmax tombstone)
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

-- Follow-up UPDATE on a row whose previous DELETE aborted must succeed cleanly
UPDATE zap_items SET tag = 'alpha-v3' WHERE id = 1;
SELECT id, tag, amount FROM zap_items ORDER BY id;

-- MVCC SAVEPOINT / ROLLBACK TO SAVEPOINT (insert, update, delete) + COMMIT
BEGIN;
INSERT INTO zap_items VALUES (5, 'kept', 55, 1.0, 'ok');
SAVEPOINT sp1;
INSERT INTO zap_items VALUES (6, 'dropped', 66, 2.0, 'nope');
UPDATE zap_items SET tag = 'sp1-updated' WHERE id = 5;
DELETE FROM zap_items WHERE id = 2;
SELECT id, tag, amount FROM zap_items ORDER BY id;
ROLLBACK TO SAVEPOINT sp1;
COMMIT;

SELECT id, tag, amount FROM zap_items ORDER BY id;

-- Secondary B-tree index creation and index lookup on zap_items
CREATE INDEX zap_items_id_idx ON zap_items (id);
SET enable_seqscan = off;
SELECT id, tag, amount FROM zap_items WHERE id = 2;
RESET enable_seqscan;

-- Stage 2: 64-row batched sequential scan, SCROLL CURSOR across batch boundaries,
-- multi-batch UPDATE/DELETE MVCC, and B-tree / GIN / BRIN secondary index scans
CREATE TABLE zap_batch (
    id int,
    grp int,
    tags text[]
) USING zapdb;

INSERT INTO zap_batch
SELECT g,
       g % 5,
       ARRAY['t' || (g % 3)::text, 'k' || (g % 7)::text]
  FROM generate_series(1, 150) AS g;

SELECT count(*), min(id), max(id), sum(id) FROM zap_batch;

-- SCROLL CURSOR forward & backward across ZAP_TAM_SCAN_BATCH (64) boundary
BEGIN;
DECLARE zb_cur SCROLL CURSOR FOR SELECT id FROM zap_batch;
MOVE FORWARD 68 FROM zb_cur;
FETCH FORWARD 2 FROM zb_cur;
FETCH BACKWARD 3 FROM zb_cur;
CLOSE zb_cur;
COMMIT;

-- Multi-batch UPDATE (Halloween guard across 64-row batches) and DELETE
UPDATE zap_batch SET grp = grp + 10 WHERE id <= 70;
SELECT count(*), sum(grp) FROM zap_batch WHERE grp >= 10;

DELETE FROM zap_batch WHERE id > 140;
SELECT count(*), max(id) FROM zap_batch;

-- Secondary B-tree Index Scan (index_fetch_tuple + MVCC visibility)
CREATE INDEX zap_batch_id_idx ON zap_batch (id);
SET enable_seqscan = off;
SET enable_bitmapscan = off;
EXPLAIN (COSTS OFF) SELECT id, grp FROM zap_batch WHERE id = 75;
SELECT id, grp FROM zap_batch WHERE id = 75;
SELECT id, grp FROM zap_batch WHERE id BETWEEN 63 AND 66 ORDER BY id;

-- MVCC visibility through secondary B-tree index on uncommitted UPDATE/DELETE + ROLLBACK
BEGIN;
UPDATE zap_batch SET grp = 999 WHERE id = 75;
DELETE FROM zap_batch WHERE id = 64;
SELECT id, grp FROM zap_batch WHERE id IN (64, 75) ORDER BY id;
ROLLBACK;
SELECT id, grp FROM zap_batch WHERE id IN (64, 75) ORDER BY id;
RESET enable_bitmapscan;
RESET enable_seqscan;

-- Secondary GIN index scan (bitmap fetch over ZapDB 0x02)
CREATE INDEX zap_batch_tags_gin_idx ON zap_batch USING gin (tags);
SET enable_seqscan = off;
SELECT count(*) FROM zap_batch WHERE tags @> ARRAY['t0', 'k0'];
RESET enable_seqscan;

-- Secondary BRIN index scan (synthetic block range build + lossy bitmap scan)
DROP INDEX zap_batch_id_idx;
CREATE INDEX zap_batch_id_brin_idx ON zap_batch USING brin (id);
SET enable_seqscan = off;
SELECT id, grp FROM zap_batch WHERE id = 120;
RESET enable_seqscan;

DROP TABLE zap_batch;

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

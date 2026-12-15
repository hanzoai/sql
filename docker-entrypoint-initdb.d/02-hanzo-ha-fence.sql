-- Hanzo SQL: Native Quasar HA mutation-boundary fencing schema & assertion function.
-- Matches hanzo.ai/ha/adapters.FenceSchemaDDL exactly.

CREATE TABLE IF NOT EXISTS hanzo_ha_fence (
    service TEXT PRIMARY KEY,
    epoch BIGINT NOT NULL CHECK (epoch > 0),
    owner TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Allow application roles to inspect the fence row and assert epochs inside
-- mutation transactions, while keeping writes restricted to the superuser /
-- hanzo-sql-ha supervisor.
GRANT SELECT ON TABLE hanzo_ha_fence TO PUBLIC;

CREATE OR REPLACE FUNCTION hanzo_ha_assert_writer_epoch(
    p_service TEXT,
    p_expected_epoch BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql
AS $$
DECLARE
    v_current_epoch BIGINT;
BEGIN
    IF p_service IS NULL OR btrim(p_service) = '' THEN
        RAISE EXCEPTION 'hanzo_ha_fence: service name is required'
            USING ERRCODE = '22023';
    END IF;

    IF p_expected_epoch IS NULL OR p_expected_epoch <= 0 THEN
        RAISE EXCEPTION 'hanzo_ha_fence: expected epoch must be positive (got %)', p_expected_epoch
            USING ERRCODE = '22023';
    END IF;

    -- Lock the fence row FOR SHARE so a concurrent epoch advance cannot commit
    -- under this transaction without serializing against it.
    SELECT epoch
      INTO v_current_epoch
      FROM hanzo_ha_fence
     WHERE service = p_service
       FOR SHARE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'hanzo_ha_fence: no fence row for service % (fail-closed)', p_service
            USING ERRCODE = '55000';
    END IF;

    IF v_current_epoch <> p_expected_epoch THEN
        RAISE EXCEPTION 'hanzo_ha_fence: stale writer epoch % for service % (current epoch is %)',
            p_expected_epoch, p_service, v_current_epoch
            USING ERRCODE = '55000';
    END IF;

    RETURN TRUE;
END;
$$;

GRANT EXECUTE ON FUNCTION hanzo_ha_assert_writer_epoch(TEXT, BIGINT) TO PUBLIC;

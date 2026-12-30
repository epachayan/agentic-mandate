-- D36: nullable as a set for payments accepted before the writer cutover.
ALTER TABLE payments ADD COLUMN decision_evidence_version integer;
ALTER TABLE payments ADD COLUMN decision_evidence_hash text;
ALTER TABLE payments ADD COLUMN decision_evidence_json text;
ALTER TABLE payments ADD CONSTRAINT payments_decision_evidence_set CHECK (
    (decision_evidence_version IS NULL AND decision_evidence_hash IS NULL AND decision_evidence_json IS NULL)
    -- IS NOT NULL is needed: a CHECK passes when it evaluates to NULL.
    OR (decision_evidence_version IS NOT NULL AND decision_evidence_version = 1 AND decision_evidence_hash IS NOT NULL AND decision_evidence_json IS NOT NULL)
);

-- Existing rows remain nullable. Once old writers are drained, every new insert must carry
-- the record; a late old writer must fail instead of silently creating new legacy evidence.
CREATE FUNCTION require_decision_evidence() RETURNS trigger AS $$
BEGIN
    IF NEW.decision_evidence_version IS NULL THEN
        RAISE EXCEPTION 'new payments require decision evidence' USING ERRCODE = '23514', CONSTRAINT = 'payments_decision_evidence_required';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER payments_decision_evidence_required BEFORE INSERT ON payments
FOR EACH ROW EXECUTE FUNCTION require_decision_evidence();

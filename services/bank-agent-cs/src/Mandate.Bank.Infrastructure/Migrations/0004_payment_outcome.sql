-- ADR D35: a payment that may have reached the bank is never failed without the bank's word.
ALTER TABLE payments
    ADD COLUMN first_sent_at  timestamptz,   -- first attempt that may have reached the bank
    ADD COLUMN resolved_by    text,          -- the operator who recorded the bank's answer
    ADD COLUMN bank_reference text,          -- the bank's reference for that answer
    ADD COLUMN resolution_key text;          -- Idempotency-Key of the reconciliation call

-- A worker bumps the version when it claims a payment, so version > 0 means it may have been sent.
UPDATE payments SET first_sent_at = created_at
WHERE status = 'submitted' OR (status = 'accepted' AND version > 0);

ALTER TABLE payments DROP CONSTRAINT payments_status_check;
ALTER TABLE payments ADD CONSTRAINT payments_status_check
    CHECK (status IN ('accepted', 'submitted', 'unresolved', 'settled', 'failed', 'rejected'));

-- An unresolved payment carries an interim receipt; the final one replaces it.
ALTER TABLE payments DROP CONSTRAINT payments_check;
ALTER TABLE payments ADD CONSTRAINT payments_receipt_check
    CHECK ((status IN ('unresolved', 'settled', 'failed', 'rejected')) = (receipt IS NOT NULL));

-- The rule itself, held by the database too. It cannot see a send that was never recorded, so it does not
-- make old replicas safe: stop them all before this migration (docs/operations.md).
ALTER TABLE payments ADD CONSTRAINT payments_failed_needs_proof
    CHECK (status <> 'failed' OR first_sent_at IS NULL OR resolved_by IS NOT NULL);

DROP INDEX payments_due;
CREATE INDEX payments_due ON payments (next_attempt_at)
    WHERE status IN ('accepted', 'submitted') OR (status = 'unresolved' AND bank_payment_id IS NOT NULL);
DROP INDEX payments_spend;
CREATE INDEX payments_spend ON payments (subject, mandate_id, created_at)
    WHERE status IN ('accepted', 'submitted', 'unresolved', 'settled');

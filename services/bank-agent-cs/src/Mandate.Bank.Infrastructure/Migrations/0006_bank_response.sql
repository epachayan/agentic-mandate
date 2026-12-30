-- D40: the external bank's signed final answer. Null when the bank did not sign, and on older payments.
ALTER TABLE payments ADD COLUMN bank_response_body text;
ALTER TABLE payments ADD COLUMN bank_response_signature text;
ALTER TABLE payments ADD CONSTRAINT payments_bank_response_set CHECK (
    (bank_response_body IS NULL) = (bank_response_signature IS NULL)
    AND (bank_response_body IS NULL OR status IN ('settled', 'rejected'))
);

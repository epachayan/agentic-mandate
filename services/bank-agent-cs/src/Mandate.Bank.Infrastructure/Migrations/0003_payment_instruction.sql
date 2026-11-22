ALTER TABLE payments
    ADD COLUMN creditor_scheme text,
    ADD COLUMN creditor_identification text,
    ADD COLUMN creditor_name text,
    ADD COLUMN initiation text;

-- Dispute evidence kept with each accepted payment (contracts/evidence.md).
ALTER TABLE payments ADD COLUMN delegation_serial  text;
ALTER TABLE payments ADD COLUMN parent_serial      text;
ALTER TABLE payments ADD COLUMN delegation_header  text;
ALTER TABLE payments ADD COLUMN delegation_peer    text;
ALTER TABLE payments ADD COLUMN approval_assertion text;

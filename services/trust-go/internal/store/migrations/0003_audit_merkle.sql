-- Merkle tree over the audit log (ADR D26, contracts/delegation.md section 9). Only complete,
-- aligned subtrees are stored: node (level, idx) covers leaves [idx * 2^level, (idx + 1) * 2^level),
-- leaf idx = seq - 1. Written in the same transaction as the audit row; never updated or deleted.
-- Rows that existed before this migration are filled in by Migrate (backfillMerkle).
CREATE TABLE IF NOT EXISTS audit_merkle_nodes (
    level smallint NOT NULL,
    idx   bigint   NOT NULL,
    hash  bytea    NOT NULL,
    PRIMARY KEY (level, idx)
);

-- Trust authority schema (contracts/delegation.md sections 7 to 10).

CREATE TABLE certificates (
    serial        text PRIMARY KEY,
    kind          text NOT NULL CHECK (kind IN ('run', 'payment')),
    sub           text NOT NULL,
    workload      text NOT NULL,
    run_id        text NOT NULL,
    parent_serial text NOT NULL DEFAULT '',
    issued_at     timestamptz NOT NULL,
    not_after     timestamptz NOT NULL,
    der           bytea NOT NULL
);
CREATE INDEX certificates_run ON certificates (run_id);
CREATE INDEX certificates_sub ON certificates (sub);
CREATE INDEX certificates_workload ON certificates (workload);
CREATE INDEX certificates_parent ON certificates (parent_serial) WHERE parent_serial <> '';

CREATE TABLE idempotency (
    workload    text NOT NULL,
    key         text NOT NULL,
    fingerprint text NOT NULL,
    status      int  NOT NULL,
    body        bytea NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workload, key)
);

CREATE TABLE revocations (
    id          text PRIMARY KEY,
    by          text NOT NULL CHECK (by IN ('serial', 'run_id', 'sub', 'workload')),
    value       text NOT NULL,
    reason      text NOT NULL,
    at          timestamptz NOT NULL,
    block_until timestamptz
);
CREATE INDEX revocations_blocks ON revocations (by, value) WHERE block_until IS NOT NULL;

CREATE TABLE revoked_serials (
    serial        text PRIMARY KEY,
    revocation_id text NOT NULL REFERENCES revocations (id),
    list_number   bigint NOT NULL
);

-- Single row holding the revocation list number (monotonic).
CREATE TABLE revocation_state (
    id     int PRIMARY KEY CHECK (id = 1),
    number bigint NOT NULL
);
INSERT INTO revocation_state (id, number) VALUES (1, 0);

-- Append-only: no UPDATE or DELETE is ever issued by the service.
CREATE TABLE audit_log (
    seq        bigint PRIMARY KEY,
    at         timestamptz NOT NULL,
    action     text NOT NULL,
    outcome    text NOT NULL,
    workload   text NOT NULL,
    client_id  text NOT NULL,
    sub        text NOT NULL,
    run_id     text NOT NULL,
    serial     text NOT NULL,
    detail     jsonb NOT NULL,
    prev_hash  bytea NOT NULL,
    entry_hash bytea NOT NULL
);

CREATE TABLE outbox (
    id            bigserial PRIMARY KEY,
    nats_subject  text NOT NULL,
    msg_id        text NOT NULL UNIQUE,
    payload       bytea NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    locked_until  timestamptz,
    published_at  timestamptz
);
CREATE INDEX outbox_unpublished ON outbox (id) WHERE published_at IS NULL;

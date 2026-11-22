-- Bank agent schema.

-- Beneficiaries the user registered at their bank. Synced from the bank (or imported by an
-- operator during onboarding); the agent can never add one.
CREATE TABLE payees (
    subject         text NOT NULL,
    payee_id        text NOT NULL,
    display_name    text NOT NULL,
    scheme_name     text NOT NULL,
    identification  text NOT NULL,
    status          text NOT NULL CHECK (status IN ('active', 'suspended')),
    aliases         text[] NOT NULL DEFAULT '{}',
    category        text,
    updated_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (subject, payee_id)
);

-- VRP consents (mandates) the user authorised at their bank, with the bank-enforced limits.
CREATE TABLE mandates (
    subject               text NOT NULL,
    mandate_id            text NOT NULL,
    status                text NOT NULL CHECK (status IN ('authorised', 'revoked', 'expired')),
    currency              text NOT NULL,
    max_individual_minor  bigint NOT NULL CHECK (max_individual_minor > 0),
    period_limit_minor    bigint NOT NULL CHECK (period_limit_minor > 0),
    period_type           text NOT NULL CHECK (period_type IN ('Day', 'Week', 'Month')),
    valid_to              timestamptz,
    debtor_account_ref    text NOT NULL,
    initiation            jsonb NOT NULL DEFAULT '{}',   -- consent Initiation, echoed on every payment
    updated_at            timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (subject, mandate_id)
);

CREATE TABLE payments (
    id               text PRIMARY KEY,
    subject          text NOT NULL,
    client_reference text NOT NULL,
    intent           jsonb NOT NULL,
    intent_hash      text NOT NULL,
    amount_minor     bigint NOT NULL CHECK (amount_minor > 0),
    currency         text NOT NULL,
    mandate_id       text NOT NULL,
    payee_id         text NOT NULL,
    end_to_end_id    text NOT NULL UNIQUE,
    approval_jti     text UNIQUE,              -- an approval can authorise exactly one payment
    status           text NOT NULL CHECK (status IN ('accepted', 'submitted', 'settled', 'failed', 'rejected')),
    bank_payment_id  text,
    reason           text,
    attempts         integer NOT NULL DEFAULT 0,
    next_attempt_at  timestamptz NOT NULL,
    created_at       timestamptz NOT NULL,
    updated_at       timestamptz NOT NULL,
    receipt          text,
    version          bigint NOT NULL DEFAULT 0,
    FOREIGN KEY (subject, mandate_id) REFERENCES mandates (subject, mandate_id),
    CHECK ((status IN ('settled', 'failed', 'rejected')) = (receipt IS NOT NULL))
);
CREATE INDEX payments_due ON payments (next_attempt_at) WHERE status IN ('accepted', 'submitted');
CREATE INDEX payments_spend ON payments (subject, mandate_id, created_at) WHERE status IN ('accepted', 'submitted', 'settled');
CREATE INDEX payments_payee ON payments (subject, payee_id) WHERE status = 'settled';

CREATE TABLE idempotency_keys (
    subject       text NOT NULL,
    key           text NOT NULL,
    request_hash  text NOT NULL,
    payment_id    text NOT NULL REFERENCES payments (id) DEFERRABLE INITIALLY DEFERRED,
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (subject, key)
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

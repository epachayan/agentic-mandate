-- Gateway schema. Applied by the embedded migrator under an advisory lock.

CREATE TABLE inbound_messages (
    message_id   text PRIMARY KEY,
    wa_id        text NOT NULL,
    received_at  timestamptz NOT NULL
);
CREATE INDEX inbound_messages_received_at ON inbound_messages (received_at);

-- Last inbound message per user: decides whether free-form WhatsApp messages are allowed
-- (24 h customer-service window) or a pre-approved template must be used.
CREATE TABLE service_windows (
    wa_id            text PRIMARY KEY,
    last_inbound_at  timestamptz NOT NULL
);

CREATE TABLE approvals (
    id               text PRIMARY KEY,
    subject          text NOT NULL,
    wa_id            text NOT NULL,
    correlation_id   text NOT NULL,
    intent           jsonb NOT NULL,
    intent_hash      text NOT NULL,
    display          jsonb NOT NULL,
    status           text NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'expired')),
    idempotency_key  text NOT NULL,
    created_at       timestamptz NOT NULL,
    expires_at       timestamptz NOT NULL,
    prompt_sent_at   timestamptz,
    decided_at       timestamptz,
    decision_msg_id  text,
    UNIQUE (subject, idempotency_key),
    CHECK ((status = 'pending') = (decided_at IS NULL))
);
CREATE INDEX approvals_pending_expiry ON approvals (expires_at) WHERE status = 'pending';

CREATE TABLE google_credentials (
    subject         text PRIMARY KEY,
    sealed_refresh  text NOT NULL,
    key_id          text NOT NULL,
    scopes          text NOT NULL,
    updated_at      timestamptz NOT NULL
);

CREATE TABLE oauth_states (
    state       text PRIMARY KEY,
    subject     text NOT NULL,
    verifier    text NOT NULL,
    expires_at  timestamptz NOT NULL
);

CREATE TABLE notifications (
    subject          text NOT NULL,
    idempotency_key  text NOT NULL,
    status           text NOT NULL CHECK (status IN ('sending', 'sent', 'failed')),
    updated_at       timestamptz NOT NULL,
    PRIMARY KEY (subject, idempotency_key)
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

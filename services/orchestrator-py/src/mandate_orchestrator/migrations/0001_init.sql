-- Orchestrator schema. LangGraph's checkpoint tables are created by AsyncPostgresSaver.setup().

-- A WhatsApp number linked to a realm account, with the agent's refresh token for that user.
CREATE TABLE identity_links (
    wa_id           text PRIMARY KEY,
    subject         text NOT NULL UNIQUE,
    sealed_refresh  text NOT NULL,
    key_id          text NOT NULL,
    linked_at       timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);

-- Authorization-code + PKCE flows in progress (single use, short-lived).
CREATE TABLE link_sessions (
    state       text PRIMARY KEY,
    wa_id       text NOT NULL,
    verifier    text NOT NULL,
    nonce       text NOT NULL,
    expires_at  timestamptz NOT NULL
);

-- Event inbox: CloudEvent ids already handled (JetStream is at-least-once).
CREATE TABLE processed_events (
    event_id      text PRIMARY KEY,
    event_type    text NOT NULL,
    processed_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX processed_events_at ON processed_events (processed_at);

-- The status reader's list of a user's latest payments (ADR D39).
CREATE INDEX payments_recent ON payments (subject, created_at DESC, id);

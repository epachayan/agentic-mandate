-- Atomic per-run payment numbering for the /pay/<n> SAN suffix and the 999 cap (CXR-17).
CREATE TABLE IF NOT EXISTS payment_slots (
    workload text NOT NULL,
    run_id   text NOT NULL,
    n        integer NOT NULL,
    PRIMARY KEY (workload, run_id)
);

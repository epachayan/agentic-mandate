using System.Data;
using System.Globalization;
using System.Reflection;
using System.Text.Json;
using Mandate.Bank.Application;
using Mandate.Bank.Domain;
using Npgsql;
using NpgsqlTypes;

namespace Mandate.Bank.Infrastructure;

/// <summary>PostgreSQL implementation of the payment store and the registry.</summary>
public sealed class PostgresStore(NpgsqlDataSource db) : IPaymentStore, IRegistry
{
    private const long MigrationLockKey = 7_311_942_002;

    public async Task MigrateAsync(CancellationToken ct)
    {
        await using var conn = await db.OpenConnectionAsync(ct);
        await Exec(conn, null, "SELECT pg_advisory_lock(@k)", ct, ("k", MigrationLockKey));
        try
        {
            await Exec(conn, null, "CREATE TABLE IF NOT EXISTS schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())", ct);
            var asm = Assembly.GetExecutingAssembly();
            foreach (var name in asm.GetManifestResourceNames().Where(n => n.EndsWith(".sql", StringComparison.Ordinal)).Order(StringComparer.Ordinal))
            {
                var version = name.Split('.')[^2];
                await using (var check = new NpgsqlCommand("SELECT 1 FROM schema_migrations WHERE version = @v", conn))
                {
                    check.Parameters.AddWithValue("v", version);
                    if (await check.ExecuteScalarAsync(ct) is not null)
                    {
                        continue;
                    }
                }
                using var reader = new StreamReader(asm.GetManifestResourceStream(name)!);
                var sql = await reader.ReadToEndAsync(ct);
                await using var tx = await conn.BeginTransactionAsync(ct);
                await Exec(conn, tx, sql, ct);
                await Exec(conn, tx, "INSERT INTO schema_migrations (version) VALUES (@v)", ct, ("v", version));
                await tx.CommitAsync(ct);
            }
        }
        finally
        {
            await Exec(conn, null, "SELECT pg_advisory_unlock(@k)", CancellationToken.None, ("k", MigrationLockKey));
        }
    }

    // ---- payments --------------------------------------------------------------------------

    public async Task<IdempotencyRecord?> FindIdempotencyAsync(string subject, string key, CancellationToken ct)
    {
        await using var cmd = db.CreateCommand("SELECT request_hash, payment_id FROM idempotency_keys WHERE subject = @s AND key = @k");
        cmd.Parameters.AddWithValue("s", subject);
        cmd.Parameters.AddWithValue("k", key);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? new IdempotencyRecord(r.GetString(0), r.GetString(1)) : null;
    }

    public async Task<CreateOutcome> CreateAcceptedAsync(NewPayment req, CancellationToken ct)
    {
        var p = req.Payment;
        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(IsolationLevel.ReadCommitted, ct);

        var inserted = await Exec(conn, tx,
            "INSERT INTO idempotency_keys (subject, key, request_hash, payment_id) VALUES (@s, @k, @h, @p) ON CONFLICT DO NOTHING",
            ct, ("s", p.Subject), ("k", req.IdempotencyKey), ("h", req.RequestHash), ("p", p.Id));
        if (inserted == 0)
        {
            await tx.RollbackAsync(ct);
            var existing = await FindIdempotencyAsync(p.Subject, req.IdempotencyKey, ct);
            if (existing is null || existing.RequestHash != req.RequestHash)
            {
                return new CreateOutcome(CreateStatus.KeyConflict, null);
            }
            return new CreateOutcome(CreateStatus.Replay, await GetAsync(p.Subject, existing.PaymentId, ct));
        }

        // Serialise payments on one mandate and re-check its mutable controls at commit time.
        await using var mandateCommand = new NpgsqlCommand("""
            SELECT status, currency, max_individual_minor, period_limit_minor, valid_to
            FROM mandates WHERE subject = @s AND mandate_id = @m FOR UPDATE
            """, conn, tx);
        mandateCommand.Parameters.AddWithValue("s", p.Subject);
        mandateCommand.Parameters.AddWithValue("m", p.Intent.MandateId);
        await using var mandateReader = await mandateCommand.ExecuteReaderAsync(ct);
        if (!await mandateReader.ReadAsync(ct) ||
            mandateReader.GetString(0) != "authorised" ||
            mandateReader.GetString(1) != p.Intent.Currency ||
            p.Intent.AmountMinor > mandateReader.GetInt64(2) ||
            (!mandateReader.IsDBNull(4) && p.CreatedAt >= mandateReader.GetFieldValue<DateTimeOffset>(4)))
        {
            await mandateReader.DisposeAsync();
            await tx.RollbackAsync(ct);
            return new CreateOutcome(CreateStatus.MandateUnavailable, null);
        }
        var periodLimitMinor = mandateReader.GetInt64(3);
        var locked = new PolicyMandate(mandateReader.GetString(0), mandateReader.GetString(1), mandateReader.GetInt64(2),
            periodLimitMinor, 0, mandateReader.IsDBNull(4) ? null : mandateReader.GetFieldValue<DateTimeOffset>(4)
                .UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture));
        await mandateReader.DisposeAsync();
        var spent = await SpentAsync(conn, tx, p.Subject, p.Intent.MandateId, req.PeriodStart, ct);
        if (spent + p.Intent.AmountMinor > periodLimitMinor)
        {
            await tx.RollbackAsync(ct);
            return new CreateOutcome(CreateStatus.PeriodLimitExceeded, null);
        }
        p = DecisionEvidence.Accept(p, locked with { PeriodSpentMinor = spent }) with { AcceptanceDecision = null, ExtractionClaimJson = null };

        try
        {
            await InsertPayment(conn, tx, p, ct);
        }
        catch (PostgresException ex) when (ex.SqlState == PostgresErrorCodes.UniqueViolation && ex.ConstraintName == "payments_approval_jti_key")
        {
            await tx.RollbackAsync(ct);
            return new CreateOutcome(CreateStatus.ApprovalReplayed, null);
        }
        await Enqueue(conn, tx, req.Event, ct);
        await tx.CommitAsync(ct);
        return new CreateOutcome(CreateStatus.Created, p);
    }

    private static async Task InsertPayment(NpgsqlConnection conn, NpgsqlTransaction tx, Payment p, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("""
            INSERT INTO payments (id, subject, client_reference, intent, intent_hash, amount_minor, currency, mandate_id, payee_id,
                end_to_end_id, approval_jti, status, attempts, next_attempt_at, created_at, updated_at, version,
                delegation_serial, parent_serial, delegation_header, delegation_peer, approval_assertion,
                creditor_scheme, creditor_identification, creditor_name, initiation,
                decision_evidence_version, decision_evidence_hash, decision_evidence_json)
            VALUES (@id, @s, @cr, @intent, @ih, @amt, @cur, @m, @payee, @e2e, @jti, @st, 0, @next, @now, @now, 0, @ds, @ps, @dh, @dp, @aa,
                @cs, @ci, @cn, @initiation, @dev, @deh, @dej)
            """, conn, tx);
        cmd.Parameters.AddWithValue("ds", (object?)p.DelegationSerial ?? DBNull.Value);
        cmd.Parameters.AddWithValue("ps", (object?)p.ParentSerial ?? DBNull.Value);
        cmd.Parameters.AddWithValue("dh", (object?)p.DelegationHeader ?? DBNull.Value);
        cmd.Parameters.AddWithValue("dp", (object?)p.DelegationPeer ?? DBNull.Value);
        cmd.Parameters.AddWithValue("aa", (object?)p.ApprovalAssertion ?? DBNull.Value);
        cmd.Parameters.AddWithValue("cs", (object?)p.Creditor?.SchemeName ?? DBNull.Value);
        cmd.Parameters.AddWithValue("ci", (object?)p.Creditor?.Identification ?? DBNull.Value);
        cmd.Parameters.AddWithValue("cn", (object?)p.Creditor?.Name ?? DBNull.Value);
        cmd.Parameters.AddWithValue("initiation", (object?)p.InitiationJson ?? DBNull.Value);
        cmd.Parameters.AddWithValue("dev", (object?)p.DecisionEvidenceVersion ?? DBNull.Value);
        cmd.Parameters.AddWithValue("deh", (object?)p.DecisionEvidenceHash ?? DBNull.Value);
        cmd.Parameters.AddWithValue("dej", (object?)p.DecisionEvidenceJson ?? DBNull.Value);
        cmd.Parameters.AddWithValue("id", p.Id);
        cmd.Parameters.AddWithValue("s", p.Subject);
        cmd.Parameters.AddWithValue("cr", p.ClientReference);
        cmd.Parameters.Add(new NpgsqlParameter("intent", NpgsqlDbType.Jsonb) { Value = PaymentIntentJson.Serialize(p.Intent) });
        cmd.Parameters.AddWithValue("ih", p.IntentHash);
        cmd.Parameters.AddWithValue("amt", p.Intent.AmountMinor);
        cmd.Parameters.AddWithValue("cur", p.Intent.Currency);
        cmd.Parameters.AddWithValue("m", p.Intent.MandateId);
        cmd.Parameters.AddWithValue("payee", p.Intent.PayeeId);
        cmd.Parameters.AddWithValue("e2e", p.EndToEndId);
        cmd.Parameters.AddWithValue("jti", (object?)p.ApprovalJti ?? DBNull.Value);
        cmd.Parameters.AddWithValue("st", p.Status.Wire());
        cmd.Parameters.AddWithValue("next", p.NextAttemptAt);
        cmd.Parameters.AddWithValue("now", p.CreatedAt);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private const string PaymentColumns =
        "id, subject, client_reference, intent, intent_hash, end_to_end_id, approval_jti, status, bank_payment_id, reason, attempts, next_attempt_at, created_at, updated_at, receipt, version, " +
        "delegation_serial, parent_serial, delegation_header, delegation_peer, approval_assertion, " +
        "creditor_scheme, creditor_identification, creditor_name, initiation, first_sent_at, resolved_by, bank_reference, resolution_key, " +
        "decision_evidence_version, decision_evidence_hash, decision_evidence_json, bank_response_body, bank_response_signature";

    private static Payment ReadPayment(NpgsqlDataReader r) => new()
    {
        Id = r.GetString(0),
        Subject = r.GetString(1),
        ClientReference = r.GetString(2),
        Intent = PaymentIntentJson.Deserialize(r.GetString(3)),
        IntentHash = r.GetString(4),
        EndToEndId = r.GetString(5),
        ApprovalJti = r.IsDBNull(6) ? null : r.GetString(6),
        Status = PaymentStatusExtensions.ParseWire(r.GetString(7)),
        BankPaymentId = r.IsDBNull(8) ? null : r.GetString(8),
        Reason = r.IsDBNull(9) ? null : r.GetString(9),
        Attempts = r.GetInt32(10),
        NextAttemptAt = r.GetFieldValue<DateTimeOffset>(11),
        CreatedAt = r.GetFieldValue<DateTimeOffset>(12),
        UpdatedAt = r.GetFieldValue<DateTimeOffset>(13),
        Receipt = r.IsDBNull(14) ? null : r.GetString(14),
        Version = r.GetInt64(15),
        DelegationSerial = r.IsDBNull(16) ? null : r.GetString(16),
        ParentSerial = r.IsDBNull(17) ? null : r.GetString(17),
        DelegationHeader = r.IsDBNull(18) ? null : r.GetString(18),
        DelegationPeer = r.IsDBNull(19) ? null : r.GetString(19),
        ApprovalAssertion = r.IsDBNull(20) ? null : r.GetString(20),
        Creditor = r.IsDBNull(21) || r.IsDBNull(22) || r.IsDBNull(23) ? null : new CreditorSnapshot(r.GetString(21), r.GetString(22), r.GetString(23)),
        InitiationJson = r.IsDBNull(24) ? null : r.GetString(24),
        FirstSentAt = r.IsDBNull(25) ? null : r.GetFieldValue<DateTimeOffset>(25),
        ResolvedBy = r.IsDBNull(26) ? null : r.GetString(26),
        BankReference = r.IsDBNull(27) ? null : r.GetString(27),
        ResolutionKey = r.IsDBNull(28) ? null : r.GetString(28),
        DecisionEvidenceVersion = r.IsDBNull(29) ? null : r.GetInt32(29),
        DecisionEvidenceHash = r.IsDBNull(30) ? null : r.GetString(30),
        DecisionEvidenceJson = r.IsDBNull(31) ? null : r.GetString(31),
        BankResponse = r.IsDBNull(32) ? null : new SignedBankResponse(r.GetString(32), r.GetString(33)),
    };

    public async Task<Payment?> GetAsync(string subject, string paymentId, CancellationToken ct)
    {
        await using var cmd = db.CreateCommand($"SELECT {PaymentColumns} FROM payments WHERE subject = @s AND id = @id");
        cmd.Parameters.AddWithValue("s", subject);
        cmd.Parameters.AddWithValue("id", paymentId);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? ReadPayment(r) : null;
    }

    public async Task<IReadOnlyList<Payment>> ListRecentAsync(string subject, int limit, CancellationToken ct)
    {
        await using var cmd = db.CreateCommand($"SELECT {PaymentColumns} FROM payments WHERE subject = @s ORDER BY created_at DESC, id LIMIT @n");
        cmd.Parameters.AddWithValue("s", subject);
        cmd.Parameters.AddWithValue("n", limit);
        var list = new List<Payment>();
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(ReadPayment(r));
        }
        return list;
    }

    public async Task<long> PeriodSpentAsync(string subject, string mandateId, DateTimeOffset periodStart, CancellationToken ct)
    {
        await using var conn = await db.OpenConnectionAsync(ct);
        return await SpentAsync(conn, null, subject, mandateId, periodStart, ct);
    }

    private static async Task<long> SpentAsync(NpgsqlConnection conn, NpgsqlTransaction? tx, string subject, string mandateId, DateTimeOffset since, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("""
            SELECT COALESCE(SUM(amount_minor), 0) FROM payments
            WHERE subject = @s AND mandate_id = @m AND created_at >= @since AND status IN ('accepted', 'submitted', 'unresolved', 'settled')
            """, conn, tx);
        cmd.Parameters.AddWithValue("s", subject);
        cmd.Parameters.AddWithValue("m", mandateId);
        cmd.Parameters.AddWithValue("since", since);
        return Convert.ToInt64(await cmd.ExecuteScalarAsync(ct), System.Globalization.CultureInfo.InvariantCulture);
    }

    public async Task<int> PriorSettledPaymentsAsync(string subject, string payeeId, CancellationToken ct)
    {
        await using var cmd = db.CreateCommand("SELECT count(*) FROM payments WHERE subject = @s AND payee_id = @p AND status = 'settled'");
        cmd.Parameters.AddWithValue("s", subject);
        cmd.Parameters.AddWithValue("p", payeeId);
        return Convert.ToInt32(await cmd.ExecuteScalarAsync(ct), System.Globalization.CultureInfo.InvariantCulture);
    }

    public async Task<IReadOnlyList<Payment>> ClaimDueAsync(int limit, TimeSpan lease, DateTimeOffset now, CancellationToken ct)
    {
        await using var cmd = db.CreateCommand($"""
            UPDATE payments SET next_attempt_at = @until, version = version + 1
            WHERE id IN (SELECT id FROM payments
                         WHERE (status IN ('accepted', 'submitted') OR (status = 'unresolved' AND bank_payment_id IS NOT NULL))
                           AND next_attempt_at <= @now
                         ORDER BY next_attempt_at LIMIT @n FOR UPDATE SKIP LOCKED)
            RETURNING {PaymentColumns}
            """);
        cmd.Parameters.AddWithValue("until", now + lease);
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("n", limit);
        var list = new List<Payment>();
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(ReadPayment(r));
        }
        return list;
    }

    public async Task<bool> UpdateAsync(Payment p, long expectedVersion, OutboxMessage? evt, CancellationToken ct)
    {
        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        var rows = await Exec(conn, tx, """
            UPDATE payments SET status = @st, bank_payment_id = @bid, reason = @reason, attempts = @att, next_attempt_at = @next,
                updated_at = @upd, receipt = @receipt, first_sent_at = @sent, resolved_by = @by, bank_reference = @ref,
                resolution_key = @rkey, bank_response_body = @brb, bank_response_signature = @brs, version = version + 1
            WHERE id = @id AND version = @ver
            """, ct, ("st", p.Status.Wire()), ("bid", (object?)p.BankPaymentId ?? DBNull.Value), ("reason", (object?)p.Reason ?? DBNull.Value),
            ("att", p.Attempts), ("next", p.NextAttemptAt), ("upd", p.UpdatedAt), ("receipt", (object?)p.Receipt ?? DBNull.Value),
            ("sent", (object?)p.FirstSentAt ?? DBNull.Value), ("by", (object?)p.ResolvedBy ?? DBNull.Value),
            ("ref", (object?)p.BankReference ?? DBNull.Value), ("rkey", (object?)p.ResolutionKey ?? DBNull.Value),
            ("brb", (object?)p.BankResponse?.Body ?? DBNull.Value), ("brs", (object?)p.BankResponse?.Signature ?? DBNull.Value),
            ("id", p.Id), ("ver", expectedVersion));
        if (rows == 0)
        {
            await tx.RollbackAsync(ct);
            return false;
        }
        if (evt is not null)
        {
            await Enqueue(conn, tx, evt, ct);
        }
        await tx.CommitAsync(ct);
        return true;
    }

    // ---- outbox ----------------------------------------------------------------------------

    private static Task<int> Enqueue(NpgsqlConnection conn, NpgsqlTransaction tx, OutboxMessage evt, CancellationToken ct) =>
        Exec(conn, tx, "INSERT INTO outbox (nats_subject, msg_id, payload) VALUES (@s, @m, @p)", ct,
            ("s", evt.Subject), ("m", evt.MsgId), ("p", evt.Payload));

    public async Task<IReadOnlyList<OutboxMessage>> ClaimOutboxAsync(int limit, TimeSpan lease, DateTimeOffset now, CancellationToken ct)
    {
        await using var cmd = db.CreateCommand("""
            UPDATE outbox SET locked_until = @until
            WHERE id IN (SELECT id FROM outbox WHERE published_at IS NULL AND (locked_until IS NULL OR locked_until < @now)
                         ORDER BY id LIMIT @n FOR UPDATE SKIP LOCKED)
            RETURNING id, nats_subject, msg_id, payload
            """);
        cmd.Parameters.AddWithValue("until", now + lease);
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("n", limit);
        var list = new List<OutboxMessage>();
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new OutboxMessage(r.GetInt64(0), r.GetString(1), r.GetString(2), (byte[])r[3]));
        }
        return list.OrderBy(m => m.Id).ToList();
    }

    public async Task MarkPublishedAsync(IReadOnlyList<long> ids, CancellationToken ct)
    {
        await using var cmd = db.CreateCommand("UPDATE outbox SET published_at = now(), locked_until = NULL WHERE id = ANY(@ids)");
        cmd.Parameters.AddWithValue("ids", ids.ToArray());
        await cmd.ExecuteNonQueryAsync(ct);
    }

    // ---- registry --------------------------------------------------------------------------

    private const string PayeeColumns = "payee_id, subject, display_name, scheme_name, identification, status, aliases, category";

    private static Payee ReadPayee(NpgsqlDataReader r) => new(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3),
        r.GetString(4), r.GetString(5), r.GetFieldValue<string[]>(6), r.IsDBNull(7) ? null : r.GetString(7));

    public async Task<Payee?> GetPayeeAsync(string subject, string payeeId, CancellationToken ct)
    {
        await using var cmd = db.CreateCommand($"SELECT {PayeeColumns} FROM payees WHERE subject = @s AND payee_id = @p");
        cmd.Parameters.AddWithValue("s", subject);
        cmd.Parameters.AddWithValue("p", payeeId);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? ReadPayee(r) : null;
    }

    public async Task<IReadOnlyList<Payee>> ListPayeesAsync(string subject, CancellationToken ct)
    {
        await using var cmd = db.CreateCommand($"SELECT {PayeeColumns} FROM payees WHERE subject = @s ORDER BY display_name");
        cmd.Parameters.AddWithValue("s", subject);
        var list = new List<Payee>();
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(ReadPayee(r));
        }
        return list;
    }

    private const string MandateColumns =
        "mandate_id, subject, status, currency, max_individual_minor, period_limit_minor, period_type, valid_to, debtor_account_ref, initiation::text";

    private static MandateConsent ReadMandate(NpgsqlDataReader r) => new(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3),
        r.GetInt64(4), r.GetInt64(5), r.GetString(6), r.IsDBNull(7) ? null : r.GetFieldValue<DateTimeOffset>(7), r.GetString(8))
    {
        InitiationJson = r.GetString(9),
    };

    public async Task<MandateConsent?> GetMandateAsync(string subject, string mandateId, CancellationToken ct)
    {
        await using var cmd = db.CreateCommand($"SELECT {MandateColumns} FROM mandates WHERE subject = @s AND mandate_id = @m");
        cmd.Parameters.AddWithValue("s", subject);
        cmd.Parameters.AddWithValue("m", mandateId);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? ReadMandate(r) : null;
    }

    public async Task<IReadOnlyList<MandateConsent>> ListMandatesAsync(string subject, CancellationToken ct)
    {
        await using var cmd = db.CreateCommand($"SELECT {MandateColumns} FROM mandates WHERE subject = @s ORDER BY mandate_id");
        cmd.Parameters.AddWithValue("s", subject);
        var list = new List<MandateConsent>();
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(ReadMandate(r));
        }
        return list;
    }

    /// <summary>Operator import (onboarding, bank sync job). Upserts by primary key.</summary>
    public async Task UpsertAsync(IEnumerable<Payee> payees, IEnumerable<MandateConsent> mandates, CancellationToken ct)
    {
        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        foreach (var m in mandates)
        {
            await using var cmd = new NpgsqlCommand("""
                INSERT INTO mandates (subject, mandate_id, status, currency, max_individual_minor, period_limit_minor, period_type, valid_to, debtor_account_ref, initiation, updated_at)
                VALUES (@s, @id, @st, @cur, @max, @lim, @pt, @vt, @dar, @init, now())
                ON CONFLICT (subject, mandate_id) DO UPDATE SET status = EXCLUDED.status, currency = EXCLUDED.currency,
                    max_individual_minor = EXCLUDED.max_individual_minor, period_limit_minor = EXCLUDED.period_limit_minor,
                    period_type = EXCLUDED.period_type, valid_to = EXCLUDED.valid_to, debtor_account_ref = EXCLUDED.debtor_account_ref,
                    initiation = EXCLUDED.initiation, updated_at = now()
                """, conn, tx);
            cmd.Parameters.AddWithValue("s", m.Subject);
            cmd.Parameters.AddWithValue("id", m.MandateId);
            cmd.Parameters.AddWithValue("st", m.Status);
            cmd.Parameters.AddWithValue("cur", m.Currency);
            cmd.Parameters.AddWithValue("max", m.MaxIndividualMinor);
            cmd.Parameters.AddWithValue("lim", m.PeriodLimitMinor);
            cmd.Parameters.AddWithValue("pt", m.PeriodType);
            cmd.Parameters.AddWithValue("vt", (object?)m.ValidTo ?? DBNull.Value);
            cmd.Parameters.AddWithValue("dar", m.DebtorAccountRef);
            cmd.Parameters.Add(new NpgsqlParameter("init", NpgsqlDbType.Jsonb) { Value = m.InitiationJson });
            await cmd.ExecuteNonQueryAsync(ct);
        }
        foreach (var p in payees)
        {
            await using var cmd = new NpgsqlCommand("""
                INSERT INTO payees (subject, payee_id, display_name, scheme_name, identification, status, aliases, category, updated_at)
                VALUES (@s, @id, @dn, @sn, @ident, @st, @al, @cat, now())
                ON CONFLICT (subject, payee_id) DO UPDATE SET display_name = EXCLUDED.display_name, scheme_name = EXCLUDED.scheme_name,
                    identification = EXCLUDED.identification, status = EXCLUDED.status, aliases = EXCLUDED.aliases,
                    category = EXCLUDED.category, updated_at = now()
                """, conn, tx);
            cmd.Parameters.AddWithValue("s", p.Subject);
            cmd.Parameters.AddWithValue("id", p.PayeeId);
            cmd.Parameters.AddWithValue("dn", p.DisplayName);
            cmd.Parameters.AddWithValue("sn", p.SchemeName);
            cmd.Parameters.AddWithValue("ident", p.Identification);
            cmd.Parameters.AddWithValue("st", p.Status);
            cmd.Parameters.AddWithValue("al", p.Aliases.ToArray());
            cmd.Parameters.AddWithValue("cat", (object?)p.Category ?? DBNull.Value);
            await cmd.ExecuteNonQueryAsync(ct);
        }
        await tx.CommitAsync(ct);
    }

    public async Task PingAsync(CancellationToken ct)
    {
        await using var cmd = db.CreateCommand("SELECT 1");
        await cmd.ExecuteScalarAsync(ct);
    }

    private static async Task<int> Exec(NpgsqlConnection conn, NpgsqlTransaction? tx, string sql, CancellationToken ct, params (string Name, object Value)[] args)
    {
        await using var cmd = new NpgsqlCommand(sql, conn, tx);
        foreach (var (name, value) in args)
        {
            cmd.Parameters.AddWithValue(name, value);
        }
        return await cmd.ExecuteNonQueryAsync(ct);
    }
}

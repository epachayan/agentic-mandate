// Bank agent.
//
//   Mandate.Bank.Api                       serve (default)
//   Mandate.Bank.Api migrate               apply migrations and exit (Kubernetes Job / init container)
//   Mandate.Bank.Api import-registry FILE  upsert payees and mandates from an onboarding/sync export

using System.Text.Json;
using Mandate.Bank.Api;
using Mandate.Bank.Domain;
using Mandate.Bank.Infrastructure;

var command = args.FirstOrDefault(a => !a.StartsWith('-')) ?? "serve";

if (command == "migrate")
{
    // The migration Job has only the database secret (deploy/k8s/base/bank-agent.yaml), as the Go services'
    // migrate commands read only DATABASE_URL; it must not need the serving settings.
    var config = new ConfigurationBuilder().AddEnvironmentVariables().AddCommandLine(args).Build();
    var connectionString = config.GetConnectionString("Bank");
    ProductionSettings.ValidateMigration(connectionString, config["ASPNETCORE_ENVIRONMENT"] ?? Environments.Production);
    await using var db = new Npgsql.NpgsqlDataSourceBuilder(connectionString).Build();
    await new PostgresStore(db).MigrateAsync(CancellationToken.None);
    return 0;
}

var app = BankApp.Build(args);
switch (command)
{
    case "serve":
        if (app.Services.GetService<PostgresStore>() is { } store)
        {
            await store.MigrateAsync(CancellationToken.None);
        }
        await app.RunAsync();
        return 0;

    case "import-registry":
        var file = args.SkipWhile(a => a != "import-registry").Skip(1).FirstOrDefault()
                   ?? throw new ArgumentException("usage: import-registry FILE");
        var pg = app.Services.GetRequiredService<PostgresStore>();
        await pg.MigrateAsync(CancellationToken.None);
        var import = JsonSerializer.Deserialize<RegistryImport>(await File.ReadAllTextAsync(file), RegistryImport.Json)
                     ?? throw new InvalidDataException("empty registry file");
        await pg.UpsertAsync(import.Payees.Select(p => p.ToDomain()), import.Mandates.Select(m => m.ToDomain()), CancellationToken.None);
        Console.WriteLine($"imported {import.Payees.Count} payees, {import.Mandates.Count} mandates");
        return 0;

    default:
        Console.Error.WriteLine($"unknown command {command}");
        return 2;
}

internal sealed record RegistryImport(List<RegistryImport.PayeeRow> Payees, List<RegistryImport.MandateRow> Mandates)
{
    public static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };

    internal sealed record PayeeRow(string Subject, string PayeeId, string DisplayName, string SchemeName, string Identification,
        string Status, List<string>? Aliases, string? Category)
    {
        public Payee ToDomain() => new(PayeeId, Subject, DisplayName, SchemeName, Identification, Status, Aliases ?? [], Category);
    }

    internal sealed record MandateRow(string Subject, string MandateId, string Status, string Currency, long MaxIndividualMinor,
        long PeriodLimitMinor, string PeriodType, DateTimeOffset? ValidTo, string DebtorAccountRef, JsonElement? Initiation)
    {
        public MandateConsent ToDomain() => new(MandateId, Subject, Status, Currency, MaxIndividualMinor, PeriodLimitMinor, PeriodType,
            ValidTo, DebtorAccountRef) { InitiationJson = Initiation?.GetRawText() ?? "{}" };
    }
}

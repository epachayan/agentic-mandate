using Mandate.Bank.Infrastructure;

namespace Mandate.Bank.Tests;

/// <summary>The committed release pins for live OPA test runs.</summary>
public static class TestPolicyRelease
{
    public static PolicyRelease Current()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "policy", "release", "bank.env")))
        {
            directory = directory.Parent;
        }

        if (directory is null)
        {
            throw new FileNotFoundException("policy/release/bank.env");
        }

        var path = Path.Combine(directory.FullName, "policy", "release");
        var hash = File.ReadAllLines(Path.Combine(path, "bank.env"))
            .Single(line => line.StartsWith("Bank__ExpectedPolicyHash=", StringComparison.Ordinal)).Split('=')[1];
        return PolicyRelease.Load(hash, "1.10.1", Path.Combine(path, "inventory.json"));
    }
}

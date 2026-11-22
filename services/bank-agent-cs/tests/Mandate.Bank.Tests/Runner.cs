using System.Diagnostics;
using System.Reflection;

namespace Mandate.Bank.Tests;

[AttributeUsage(AttributeTargets.Method)]
public sealed class TestAttribute : Attribute;

/// <summary>Skips a test unless an environment variable is set (integration dependencies).</summary>
[AttributeUsage(AttributeTargets.Method)]
public sealed class RequiresEnvAttribute(string name) : Attribute
{
    public string Name { get; } = name;
}

public static class Assert
{
    public static void True(bool cond, string what)
    {
        if (!cond)
        {
            throw new AssertionException(what);
        }
    }

    public static void Equal<T>(T expected, T actual, string what)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
        {
            throw new AssertionException($"{what}: expected <{expected}> got <{actual}>");
        }
    }

    public static async Task<TEx> ThrowsAsync<TEx>(Func<Task> f, string what) where TEx : Exception
    {
        try
        {
            await f();
        }
        catch (TEx ex)
        {
            return ex;
        }
        throw new AssertionException($"{what}: expected {typeof(TEx).Name}");
    }

    public static TEx Throws<TEx>(Action f, string what) where TEx : Exception
    {
        try
        {
            f();
        }
        catch (TEx ex)
        {
            return ex;
        }
        throw new AssertionException($"{what}: expected {typeof(TEx).Name}");
    }
}

public sealed class AssertionException(string message) : Exception(message);

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        if (args is ["--delegation-verdicts", var cases])
        {
            return DelegationVerdicts.Print(cases); // contracts/tools/delegation_diff.py
        }
        var filter = args.FirstOrDefault();
        var tests = typeof(Program).Assembly.GetTypes()
            .SelectMany(t => t.GetMethods(BindingFlags.Public | BindingFlags.Static | BindingFlags.Instance))
            .Where(m => m.GetCustomAttribute<TestAttribute>() is not null)
            .Where(m => filter is null || $"{m.DeclaringType!.Name}.{m.Name}".Contains(filter, StringComparison.OrdinalIgnoreCase))
            .OrderBy(m => m.DeclaringType!.Name).ThenBy(m => m.Name)
            .ToList();
        int passed = 0, failed = 0, skipped = 0;
        foreach (var m in tests)
        {
            var name = $"{m.DeclaringType!.Name}.{m.Name}";
            var env = m.GetCustomAttribute<RequiresEnvAttribute>();
            if (env is not null && string.IsNullOrEmpty(Environment.GetEnvironmentVariable(env.Name)))
            {
                Console.WriteLine($"SKIP {name} ({env.Name} not set)");
                skipped++;
                continue;
            }
            var sw = Stopwatch.StartNew();
            try
            {
                var target = m.IsStatic ? null : Activator.CreateInstance(m.DeclaringType!);
                if (m.Invoke(target, null) is Task t)
                {
                    await t.WaitAsync(TimeSpan.FromSeconds(60));
                }
                if (target is IAsyncDisposable ad)
                {
                    await ad.DisposeAsync();
                }
                else
                {
                    (target as IDisposable)?.Dispose();
                }
                Console.WriteLine($"PASS {name} ({sw.ElapsedMilliseconds} ms)");
                passed++;
            }
            catch (Exception ex)
            {
                var inner = ex is TargetInvocationException { InnerException: { } ie } ? ie : ex;
                Console.WriteLine($"FAIL {name}: {inner.GetType().Name}: {inner.Message}");
                if (inner is not AssertionException)
                {
                    Console.WriteLine(inner.StackTrace);
                }
                failed++;
            }
        }
        Console.WriteLine($"\n{passed} passed, {failed} failed, {skipped} skipped");
        return failed;
    }
}

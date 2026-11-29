# Building without registry access

Normal builds use the package registries (Go module proxy, NuGet, PyPI). This repository was
first built and tested in a sandbox where the Go module proxy, NuGet and most vanity import hosts
were blocked but GitHub and PyPI were reachable. The current source uses these paths:

* **Go modules** use their public module paths. The service `replace` directives point only to
  the repository's shared `libs/go` module, not GitHub mirrors or private dependency feeds.
* **`-p:MandateOffline=true`** for the C# solution swaps the NuGet packages (Npgsql, NATS.Net,
  Microsoft.IdentityModel, JwtBearer) for the same libraries compiled from their upstream GitHub
  tags (`Npgsql 9.0.4`, `NATS.Net 2.6.11`, `IdentityModel 8.14.0`, `ASP.NET Core 10 JwtBearer`)
  and leaves out the OpenTelemetry exporter wiring (`#if OTEL_SDK`). Default builds use NuGet.

What this means for you: on a normal machine run `dotnet build` (NuGet) and `go build`. The code
paths tested offline are the same source, except the ~10 lines of OTel SDK registration in
`BankApp.ConfigureTelemetry`, which compile only with the NuGet packages.

The optional `vendor/build` outputs are not part of this repository. Offline users must supply
and review those upstream builds, including their licences and provenance; a successful normal
NuGet build does not verify an externally supplied offline dependency bundle.

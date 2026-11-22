# Building without registry access

Normal builds use the package registries (Go module proxy, NuGet, PyPI). This repository was
first built and tested in a sandbox where the Go module proxy, NuGet and most vanity import hosts
were blocked but GitHub and PyPI were reachable. Two accommodations remain, both harmless on a
normal network:

* **Go `replace` directives** in `services/gateway-go/go.mod` point `golang.org/x/*`,
  `google.golang.org/*`, `go.opentelemetry.io/*`, `gopkg.in/yaml.v3` and similar at their
  canonical GitHub mirrors, at the same versions. Remove them (`go mod edit -dropreplace ...`) to
  go back to vanity paths; nothing else changes.
* **`-p:MandateOffline=true`** for the C# solution swaps the NuGet packages (Npgsql, NATS.Net,
  Microsoft.IdentityModel, JwtBearer) for the same libraries compiled from their upstream GitHub
  tags (`Npgsql 9.0.4`, `NATS.Net 2.6.11`, `IdentityModel 8.14.0`, `ASP.NET Core 10 JwtBearer`)
  and leaves out the OpenTelemetry exporter wiring (`#if OTEL_SDK`). Default builds use NuGet.

What this means for you: on a normal machine run `dotnet build` (NuGet) and `go build`. The code
paths tested offline are the same source, except the ~10 lines of OTel SDK registration in
`BankApp.ConfigureTelemetry`, which compile only with the NuGet packages.

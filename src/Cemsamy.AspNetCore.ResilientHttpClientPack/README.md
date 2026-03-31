# Cemsamy.AspNetCore.ResilientHttpClientPack

`Cemsamy.AspNetCore.ResilientHttpClientPack` provides resilient named `HttpClient` registrations and reusable builder extensions on top of the modern .NET HTTP resilience stack.

## Target

- `.NET 10 LTS`
- namespace: `Cemsamy.AspNetCore.ResilientHttpClientPack`

## Install

```bash
dotnet add package Cemsamy.AspNetCore.ResilientHttpClientPack
```

## Public API

- `services.AddResilientHttpClientPack()`
- `ResilientHttpClientNames`
- `AddToolkitStandardResilience()`

## Program.cs

```csharp
using Cemsamy.AspNetCore.ResilientHttpClientPack;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddResilientHttpClientPack();
```

## Default Named Clients

The package registers:

- `ResilientHttpClientNames.ExternalAuth`
- `ResilientHttpClientNames.ExternalApi`

Both clients are configured with the standard .NET resilience pipeline.

## Minimal Usage

Use a pre-registered named client:

```csharp
public sealed class OAuthClient
{
    private readonly IHttpClientFactory _httpClientFactory;

    public OAuthClient(IHttpClientFactory httpClientFactory)
    {
        _httpClientFactory = httpClientFactory;
    }

    public Task<HttpResponseMessage> GetAsync(CancellationToken cancellationToken)
    {
        var client = _httpClientFactory.CreateClient(ResilientHttpClientNames.ExternalAuth);
        return client.GetAsync("/oauth/token", cancellationToken);
    }
}
```

Apply the same resilience behavior to a custom client:

```csharp
using Cemsamy.AspNetCore.ResilientHttpClientPack;

builder.Services.AddHttpClient("BillingApi", client =>
{
    client.BaseAddress = new Uri("https://billing.example.com");
    client.Timeout = Timeout.InfiniteTimeSpan;
})
.AddToolkitStandardResilience();
```

## Notes

- The package uses the current .NET resilience handler model instead of the older Polly adapter pipeline.
- `Timeout.InfiniteTimeSpan` is used with custom clients so the resilience handler remains the single timeout authority.

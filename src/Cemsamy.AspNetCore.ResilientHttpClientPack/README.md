# Cemsamy.AspNetCore.ResilientHttpClientPack

`Cemsamy.AspNetCore.ResilientHttpClientPack` provides production-hardened named `HttpClient` registrations and reusable builder extensions on top of the .NET 10 `Microsoft.Extensions.Http.Resilience` (Polly v8) stack. Works in both ASP.NET Core web apps and non-ASP.NET Core Worker/console hosts.

## Target

- `.NET 10 LTS`
- namespace: `Cemsamy.AspNetCore.ResilientHttpClientPack`

## Install

```bash
dotnet add package Cemsamy.AspNetCore.ResilientHttpClientPack
```

## Key Hardening Guarantees (v2.0.0)

- **Idempotency-safe retries by default:** Only RFC 9110 safe HTTP methods (`GET`, `HEAD`, `OPTIONS`, `TRACE`) are retried unconditionally. Non-idempotent methods (`POST`, `PUT`, `PATCH`, `DELETE`) are **never** retried unless a non-empty `Idempotency-Key` header (when `SafeMethodsOrIdempotencyKey` is active) or `ResilientHttpRequestOptions.AllowRetryKey` is explicitly provided.
- **Zero shared cookie leakage:** `SocketsHttpHandler.UseCookies` defaults to `false` to prevent cross-user/cross-tenant session cookie contamination across pooled handlers.
- **Redirect header protection:** `SocketsHttpHandler.AllowAutoRedirect` defaults to `false` to prevent custom credentials (`X-Api-Key`, `X-Auth-Token`, `Authorization`) from leaking on `3xx` redirects.
- **Single timeout authority & DNS rotation:** `HttpClient.Timeout` and handler lifetime are set to `Timeout.InfiniteTimeSpan`, while Polly enforces `AttemptTimeout` and `TotalRequestTimeout`, and `SocketsHttpHandler.PooledConnectionLifetime` rotates pooled connections (default `5m`).
- **Anti-stacking:** Existing `ResilienceHandler` instances (such as .NET Aspire `ConfigureHttpClientDefaults`) are cleared when `ReplaceExistingResilienceHandlers` is `true` (default), preventing multiplicative retry amplification.
- **Startup validation & live reload:** `ValidateOnStart()` enforces timeout, circuit breaker, retry, and transport invariants at startup, and `IOptionsMonitor<ResilientHttpClientOptions>` supports live configuration reloads.
- **Sensitive header log redaction:** Redacts `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `X-Auth-Token`, and any `AdditionalRedactedHeaders` in HTTP client logs.

## Public API

- `services.AddResilientHttpClientPack(Action<ResilientHttpClientPackOptions>? configure = null)`
- `services.AddResilientHttpClientPack(IConfiguration configuration, string sectionName = ResilientHttpClientPackOptions.DefaultSectionName, Action<ResilientHttpClientPackOptions>? configure = null)`
- `builder.AddToolkitResilience(Action<ResilientHttpClientOptions>? configure = null)`
- `builder.AddToolkitResilience(ResilientHttpClientProfile profile, Action<ResilientHttpClientOptions>? configure = null)`
- `builder.AddToolkitStandardResilience(...)`
- `ResilientHttpClientNames` (`ExternalAuth`, `ExternalApi`)
- `ResilientHttpClientProfile` (`Standard`, `FastFail`, `BackgroundJob`)
- `RetrySafetyMode` (`SafeMethodsOnly`, `SafeMethodsOrIdempotencyKey`, `AllMethods`)
- `ResilientHttpRequestOptions` (`AllowRetryKey`, `DefaultIdempotencyKeyHeaderName`)
- `ResilientHttpClientPackOptions`, `ResilientHttpClientOptions`, `ResilientHttpClientOptionsValidator`

## Built-in Profiles

| Profile | Total Timeout | Attempt Timeout | Retries | Retry Safety Mode | Circuit Breaker | Connect Timeout |
| --- | --- | --- | --- | --- | --- | --- |
| `Standard` (`ExternalApi`) | `30s` | `10s` | `3` (`1s` exp + jitter, `MaxDelay=10s`, `MaxRetryAfterDelay=10s`) | `SafeMethodsOrIdempotencyKey` | `0.10`, min `30`, `30s` sampling, `15s` break | `5s` |
| `FastFail` (`ExternalAuth`) | `10s` | `3s` | `2` (`300ms` exp + jitter, `MaxDelay=2s`, `MaxRetryAfterDelay=3s`) | `SafeMethodsOnly` | `0.20`, min `20`, `15s` sampling, `15s` break | `2s` |
| `BackgroundJob` | `120s` | `30s` | `4` (`2s` exp + jitter, `MaxDelay=30s`, `MaxRetryAfterDelay=30s`) | `SafeMethodsOrIdempotencyKey` | `0.25`, min `20`, `60s` sampling, `30s` break | `10s` |

## Usage

### Register Default & Named Clients

```csharp
using Cemsamy.AspNetCore.ResilientHttpClientPack;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddResilientHttpClientPack(options =>
{
    options.ExternalAuth.BaseAddress = new Uri("https://auth.example.com");
    options.ExternalApi.BaseAddress = new Uri("https://api.example.com");
});
```

### Bind from Configuration (`appsettings.json`)

```csharp
builder.Services.AddResilientHttpClientPack(builder.Configuration);
```

### OAuth Token Client (`ExternalAuth` with `POST`)

```csharp
public sealed class OAuthClient
{
    private readonly IHttpClientFactory _httpClientFactory;

    public OAuthClient(IHttpClientFactory httpClientFactory)
    {
        _httpClientFactory = httpClientFactory;
    }

    public Task<HttpResponseMessage> RequestTokenAsync(
        HttpContent formContent,
        CancellationToken cancellationToken)
    {
        var client = _httpClientFactory.CreateClient(ResilientHttpClientNames.ExternalAuth);
        return client.PostAsync("/oauth/token", formContent, cancellationToken);
    }
}
```

### Custom Client with Idempotency Opt-In

```csharp
builder.Services.AddHttpClient("BillingApi", client =>
{
    client.BaseAddress = new Uri("https://billing.example.com");
})
.AddToolkitResilience(ResilientHttpClientProfile.Standard);

// Opt-in a single POST charge request via Idempotency-Key header:
using var request = new HttpRequestMessage(HttpMethod.Post, "/v1/charges");
request.Headers.Add(ResilientHttpRequestOptions.DefaultIdempotencyKeyHeaderName, Guid.NewGuid().ToString("N"));
```

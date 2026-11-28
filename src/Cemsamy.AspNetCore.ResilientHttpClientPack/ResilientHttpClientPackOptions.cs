namespace Cemsamy.AspNetCore.ResilientHttpClientPack;

/// <summary>
/// Top-level options for <see cref="ResilientHttpClientPackServiceCollectionExtensions.AddResilientHttpClientPack(Microsoft.Extensions.DependencyInjection.IServiceCollection, Action{ResilientHttpClientPackOptions}?)"/>.
/// </summary>
public sealed class ResilientHttpClientPackOptions
{
    /// <summary>
    /// Default configuration section name (<c>"ResilientHttpClientPack"</c>).
    /// </summary>
    public const string DefaultSectionName = "ResilientHttpClientPack";

    /// <summary>
    /// Gets or sets a value indicating whether the default named clients
    /// (<see cref="ResilientHttpClientNames.ExternalAuth"/> and <see cref="ResilientHttpClientNames.ExternalApi"/>)
    /// are registered automatically. Defaults to <see langword="true"/>.
    /// </summary>
    public bool RegisterDefaultClients { get; set; } = true;

    /// <summary>
    /// Gets or sets the configuration for the <see cref="ResilientHttpClientNames.ExternalAuth"/> named client.
    /// Defaults to the <see cref="ResilientHttpClientProfile.FastFail"/> preset.
    /// </summary>
    public ResilientHttpClientOptions ExternalAuth { get; set; } =
        ResilientHttpClientOptions.CreatePreset(ResilientHttpClientProfile.FastFail);

    /// <summary>
    /// Gets or sets the configuration for the <see cref="ResilientHttpClientNames.ExternalApi"/> named client.
    /// Defaults to the <see cref="ResilientHttpClientProfile.Standard"/> preset.
    /// </summary>
    public ResilientHttpClientOptions ExternalApi { get; set; } =
        ResilientHttpClientOptions.CreatePreset(ResilientHttpClientProfile.Standard);

    /// <summary>
    /// Gets the dictionary of additional named resilient HTTP clients to register.
    /// </summary>
    public IDictionary<string, ResilientHttpClientOptions> Clients { get; } =
        new Dictionary<string, ResilientHttpClientOptions>(StringComparer.OrdinalIgnoreCase);

    internal void CopyFrom(ResilientHttpClientPackOptions source)
    {
        ArgumentNullException.ThrowIfNull(source);

        RegisterDefaultClients = source.RegisterDefaultClients;

        if (source.ExternalAuth is not null)
        {
            ExternalAuth.CopyFrom(source.ExternalAuth);
        }

        if (source.ExternalApi is not null)
        {
            ExternalApi.CopyFrom(source.ExternalApi);
        }

        Clients.Clear();
        foreach (var (key, value) in source.Clients)
        {
            var copy = value is not null
                ? CreateCopy(value)
                : new ResilientHttpClientOptions();
            Clients[key] = copy;
        }
    }

    private static ResilientHttpClientOptions CreateCopy(ResilientHttpClientOptions source)
    {
        var copy = new ResilientHttpClientOptions();
        copy.CopyFrom(source);
        return copy;
    }
}

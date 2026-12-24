using CK.Core;

namespace CK.AppIdentity.KeyManagement;

/// <summary>
/// The "CngKeyStore" option of the KeyManagement feature: the identity keys of a local party are in a Windows CNG key
/// storage provider (see <see cref="CngCoreKeyStore"/>). Enabled by default: referencing this package says that the keys
/// must be in the provider; <c>"KeyManagement": { "CngKeyStore": false }</c> puts the keys of a party in files.
/// <code>
/// "KeyManagement": {
///   "CngKeyStore": {
///     "Provider": "Microsoft Platform Crypto Provider", // The default: the TPM.
///     "AllowFallback": false,                           // The default.
///     "MachineWide": false                              // The default.
///   }
/// }
/// </code>
/// Its model is <see cref="CngKeyStoreConfiguration"/>.
/// </summary>
[PartyFeatureOption( "CngKeyStore", OptOut = true )]
public sealed class CngKeyStoreOption : IPartyComponentOption<KeyManagementFeatureDriver>
{
    /// <summary>
    /// Initializes a new <see cref="CngKeyStoreOption"/> from its (checked) model.
    /// </summary>
    /// <param name="configuration">The model of the "CngKeyStore" section of the KeyManagement feature (its defaults when the section is absent or <c>true</c>).</param>
    public CngKeyStoreOption( CngKeyStoreConfiguration configuration )
    {
        Provider = configuration.Provider ?? CngCoreKeyStore.DefaultProviderName;
        AllowFallback = configuration.AllowFallback;
        MachineWide = configuration.MachineWide;
    }

    /// <summary>
    /// Gets the CNG provider name. Defaults to <see cref="CngCoreKeyStore.DefaultProviderName"/> (the TPM).
    /// </summary>
    public string Provider { get; }

    /// <summary>
    /// Gets whether the keys go to the <see cref="DefaultCoreKeyStore"/> (with a warning) when the provider is not usable
    /// (another OS, no chip, a chip disabled in firmware, a missing driver). Defaults to false: an unusable provider stops
    /// the party from starting rather than silently downgrading to file keys. Set it in the "Defaults" of the root for a
    /// mixed fleet.
    /// </summary>
    public bool AllowFallback { get; }

    /// <summary>
    /// Gets whether the keys are CNG machine keys (default access: administrators and LocalSystem) instead of keys of the
    /// service account, for services whose account may change. Creating them in the TPM provider usually needs
    /// administrative rights. Defaults to false.
    /// </summary>
    public bool MachineWide { get; }
}

/// <summary>
/// The configuration model of the <see cref="CngKeyStoreOption"/>: every key is optional (the defaults of the option).
/// </summary>
[ConfigurationModel]
public sealed class CngKeyStoreConfiguration : IConfigurationModel
{
    /// <summary>
    /// Gets the CNG provider name. Defaults to <see cref="CngCoreKeyStore.DefaultProviderName"/> (the TPM).
    /// </summary>
    public string? Provider { get; init; }

    /// <summary>
    /// Gets whether the keys go to the <see cref="DefaultCoreKeyStore"/> (with a warning) when the provider is not usable.
    /// Defaults to false (see <see cref="CngKeyStoreOption.AllowFallback"/>).
    /// </summary>
    public bool AllowFallback { get; init; }

    /// <summary>
    /// Gets whether the keys are CNG machine keys instead of keys of the service account. Defaults to false (see
    /// <see cref="CngKeyStoreOption.MachineWide"/>).
    /// </summary>
    public bool MachineWide { get; init; }

    /// <summary>
    /// Checks the provider name.
    /// </summary>
    /// <param name="context">The validation context.</param>
    public void Validate( IConfigurationValidationContext context )
    {
        if( Provider != null && string.IsNullOrWhiteSpace( Provider ) ) context.Error( $"'{context.Path}:Provider': a CNG provider name is expected." );
    }
}

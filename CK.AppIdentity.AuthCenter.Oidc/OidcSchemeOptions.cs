using CK.Core;
using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Text.RegularExpressions;

namespace CK.AppIdentity.AuthCenter.Oidc;

/// <summary>
/// The settings of an OpenID Connect scheme of a local Authentication Center, from its configuration
/// (<see cref="OidcSchemeConfiguration"/>, the "AuthCenter:Oidc:Schemes:&lt;Suffix&gt;" section). The scheme is "Oidc.&lt;Suffix&gt;": the login uses the "Oidc" login provider with the
/// <c>SchemeSuffix</c> and the <c>Sub</c> of the identity (the payload of CK.DB.User.UserOidc for instance).
/// <para>
/// A scheme accepts a single issuer: <c>sub</c> is unique per issuer only, and the identity of an actor is
/// (scheme, sub). Multi-tenant endpoints (whose issuer varies) are not supported.
/// </para>
/// </summary>
public sealed partial class OidcSchemeOptions
{
    OidcSchemeOptions( string suffix,
                       Uri authority,
                       string issuer,
                       string clientId,
                       string clientSecret,
                       string? tokenEndpointAuthMethod,
                       string scopes,
                       bool getClaimsFromUserInfoEndpoint,
                       ImmutableArray<string> excludedClaims,
                       bool allowAccountCreation,
                       TimeSpan criticalLifetime )
    {
        Suffix = suffix;
        Authority = authority;
        Issuer = issuer;
        ClientId = clientId;
        ClientSecret = clientSecret;
        TokenEndpointAuthMethod = tokenEndpointAuthMethod;
        Scopes = scopes;
        GetClaimsFromUserInfoEndpoint = getClaimsFromUserInfoEndpoint;
        ExcludedClaims = excludedClaims;
        AllowAccountCreation = allowAccountCreation;
        CriticalLifetime = criticalLifetime;
    }

    /// <summary>
    /// Gets the scheme suffix (the configuration key): letters and digits, not starting with "Oidc".
    /// </summary>
    public string Suffix { get; }

    /// <summary>
    /// Gets the scheme: "Oidc.<see cref="Suffix"/>".
    /// </summary>
    public string Scheme => "Oidc." + Suffix;

    /// <summary>
    /// Gets the authority: the discovery document is "<c>&lt;Authority&gt;/.well-known/openid-configuration</c>".
    /// It must be https (http is accepted on a loopback address, for the development and the tests).
    /// </summary>
    public Uri Authority { get; }

    /// <summary>
    /// Gets the issuer: the "iss" of the identity tokens must be exactly this one (and the discovery document must
    /// announce it). Defaults to the <see cref="Authority"/> (without trailing '/').
    /// </summary>
    public string Issuer { get; }

    /// <summary>
    /// Gets the client identifier at the provider (the expected audience of the identity tokens).
    /// </summary>
    public string ClientId { get; }

    /// <summary>
    /// Gets the client secret at the provider. Only the Authentication Center knows it.
    /// </summary>
    public string ClientSecret { get; }

    /// <summary>
    /// The <see cref="TokenEndpointAuthMethod"/> that sends the client secret in an HTTP Basic Authorization header (RFC 6749
    /// section 2.3.1): the default of OpenID Connect.
    /// </summary>
    public const string ClientSecretBasic = "client_secret_basic";

    /// <summary>
    /// The <see cref="TokenEndpointAuthMethod"/> that sends the client secret in the body of the token request.
    /// </summary>
    public const string ClientSecretPost = "client_secret_post";

    /// <summary>
    /// Gets how the client authenticates at the token endpoint: <see cref="ClientSecretBasic"/> or <see cref="ClientSecretPost"/>.
    /// When null (the default), it is chosen from the <c>token_endpoint_auth_methods_supported</c> of the discovery
    /// document: <see cref="ClientSecretBasic"/> (the default of the specification when the provider announces nothing),
    /// <see cref="ClientSecretPost"/> only when the provider announces it and not the basic one.
    /// </summary>
    public string? TokenEndpointAuthMethod { get; }

    /// <summary>
    /// Gets the requested scopes (space separated, "openid" is always included). Defaults to "openid".
    /// </summary>
    public string Scopes { get; }

    /// <summary>
    /// Gets whether a callback URL (the redirect URI of a login) is well formed: an absolute https URL (http only on a
    /// loopback address) without query nor fragment. Its origin must also be the one of the party that relays the login
    /// (<see cref="PartyOrigins"/>): the callback URLs are derived from the public URLs of the parties, never configured.
    /// </summary>
    /// <param name="callbackUrl">The callback URL.</param>
    /// <returns>True if it is well formed.</returns>
    public static bool IsValidCallbackUrl( string? callbackUrl )
    {
        return Uri.TryCreate( callbackUrl, UriKind.Absolute, out var u ) && IsAllowedUri( u ) && u.Query.Length == 0 && u.Fragment.Length == 0;
    }

    /// <summary>
    /// Gets whether the claims are completed by the UserInfo endpoint of the provider, with the access token, after the
    /// code exchange (an explicit extra HTTP call per login). Some providers send the profile, email and phone claims
    /// from this endpoint only. The UserInfo <c>sub</c> must be the one of the identity token. Defaults to false.
    /// </summary>
    public bool GetClaimsFromUserInfoEndpoint { get; }

    /// <summary>
    /// Gets the claims that the application must not keep (exact names: personal data it doesn't want, large claims
    /// like Entra's "groups"). The protocol claims and "sub" are never kept. Empty by default.
    /// </summary>
    public ImmutableArray<string> ExcludedClaims { get; }

    /// <summary>
    /// Gets whether an identity bound to no actor may create an account (through the application's
    /// <see cref="IAutoCreateAccountService"/>, that keeps its own conditions). Defaults to false.
    /// </summary>
    public bool AllowAccountCreation { get; }

    /// <summary>
    /// Gets the lifetime of the Critical level after the authentication of the user at the provider (0: never Critical, for a
    /// provider that the deployment doesn't trust enough). Defaults to 5 minutes.
    /// </summary>
    public TimeSpan CriticalLifetime { get; }

    [GeneratedRegex( "^[A-Za-z0-9]+$" )]
    private static partial Regex SuffixRegex();

    internal static bool IsAllowedUri( Uri u ) => u.Scheme == Uri.UriSchemeHttps || (u.Scheme == Uri.UriSchemeHttp && u.IsLoopback);

    // The schemes of the (checked) configuration of the option.
    internal static ImmutableArray<OidcSchemeOptions> Create( AuthCenterOidcOptionConfiguration configuration )
    {
        return configuration.Schemes.Select( kv => Create( kv.Key, kv.Value ) ).ToImmutableArray();
    }

    static OidcSchemeOptions Create( string suffix, OidcSchemeConfiguration c )
    {
        var scopes = (c.Scopes ?? "openid").Split( ' ', StringSplitOptions.RemoveEmptyEntries ).ToList();
        if( !scopes.Contains( "openid" ) ) scopes.Insert( 0, "openid" );
        return new OidcSchemeOptions( suffix,
                                      c.Authority,
                                      c.Issuer ?? c.Authority.ToString().TrimEnd( '/' ),
                                      c.ClientId,
                                      // At run time, the handles of the secrets are resolved: it is a value.
                                      c.ClientSecret.Value ?? throw new InvalidOperationException( $"The ClientSecret of the OpenID Connect scheme '{suffix}' is an unresolved handle ({c.ClientSecret})." ),
                                      c.TokenEndpointAuthMethod,
                                      string.Join( ' ', scopes ),
                                      c.GetClaimsFromUserInfoEndpoint,
                                      c.ExcludedClaims.ToImmutableArray(),
                                      c.AllowAccountCreation,
                                      c.CriticalLifetime );
    }

    /// <summary>
    /// Gets whether a scheme suffix is valid: letters and digits, not starting with "Oidc".
    /// </summary>
    /// <param name="suffix">The suffix.</param>
    /// <returns>True when it is valid.</returns>
    public static bool IsValidSuffix( string suffix ) => SuffixRegex().IsMatch( suffix ) && !suffix.StartsWith( "Oidc", StringComparison.OrdinalIgnoreCase );
}

/// <summary>
/// The configuration of the "Oidc" option of the AuthCenter: its schemes by suffix (the scheme is "Oidc.&lt;Suffix&gt;").
/// <code>
/// "AuthCenter": {
///   "Oidc": {
///     "Schemes": {
///       "Google": { "Authority": "https://accounts.google.com", "ClientId": "...", "ClientSecret": { "$SECRET": "Google:ClientSecret" } }
///     }
///   }
/// }
/// </code>
/// </summary>
[ConfigurationModel]
public sealed class AuthCenterOidcOptionConfiguration : IConfigurationModel
{
    /// <summary>
    /// Gets the schemes by suffix: letters and digits, not starting with "Oidc".
    /// </summary>
    public IReadOnlyDictionary<string, OidcSchemeConfiguration> Schemes { get; init; } = new Dictionary<string, OidcSchemeConfiguration>();

    /// <inheritdoc />
    public void Validate( IConfigurationValidationContext context )
    {
        foreach( var suffix in Schemes.Keys.Where( k => !OidcSchemeOptions.IsValidSuffix( k ) ) )
        {
            context.Error( $"'{context.Path}:Schemes:{suffix}': the scheme suffix must be letters and digits and must not start with 'Oidc'." );
        }
    }
}

/// <summary>
/// The configuration of an OpenID Connect scheme (see <see cref="OidcSchemeOptions"/>).
/// </summary>
[ConfigurationModel]
public sealed class OidcSchemeConfiguration : IConfigurationModel
{
    /// <summary>
    /// Gets the authority: an absolute https URL (http only on a loopback address).
    /// </summary>
    public required Uri Authority { get; init; }

    /// <summary>
    /// Gets the issuer of the identity tokens (the authority without its trailing '/' by default).
    /// </summary>
    public string? Issuer { get; init; }

    /// <summary>
    /// Gets the client identifier at the provider.
    /// </summary>
    public required string ClientId { get; init; }

    /// <summary>
    /// Gets the client secret at the provider: a secret (its type says it), its configuration is a handle
    /// (<c>{ "$SECRET": "&lt;Name&gt;" }</c>).
    /// </summary>
    public required ConfigurationSecretValue ClientSecret { get; init; }

    /// <summary>
    /// Gets how the client authenticates at the token endpoint: "client_secret_basic" or "client_secret_post" (chosen from
    /// the discovery document when absent).
    /// </summary>
    public string? TokenEndpointAuthMethod { get; init; }

    /// <summary>
    /// Gets the scopes, separated by spaces ("openid" is always one of them).
    /// </summary>
    public string? Scopes { get; init; }

    /// <summary>
    /// Gets whether the claims are completed by the UserInfo endpoint of the provider.
    /// </summary>
    public bool GetClaimsFromUserInfoEndpoint { get; init; }

    /// <summary>
    /// Gets the claims that the application must not keep.
    /// </summary>
    public IReadOnlyList<string> ExcludedClaims { get; init; } = [];

    /// <summary>
    /// Gets whether an identity bound to no actor may create an account.
    /// </summary>
    public bool AllowAccountCreation { get; init; }

    /// <summary>
    /// Gets the lifetime of the Critical level after the authentication of the user at the provider: 0 when the scheme never
    /// elevates to the Critical level (a provider that the deployment doesn't trust enough). Defaults to 5 minutes, at most
    /// the session lifetime of the AuthCenter.
    /// </summary>
    public TimeSpan CriticalLifetime { get; init; } = TimeSpan.FromMinutes( 5 );

    /// <inheritdoc />
    public void Validate( IConfigurationValidationContext context )
    {
        if( !Authority.IsAbsoluteUri || !OidcSchemeOptions.IsAllowedUri( Authority ) )
        {
            context.Error( $"'{context.Path}:Authority' must be an absolute https URL (http only on a loopback address)." );
        }
        if( string.IsNullOrWhiteSpace( ClientId ) ) context.Error( $"'{context.Path}:ClientId' is required." );
        // A handle is resolved at run time (the tools read it before).
        if( !ClientSecret.IsHandle && string.IsNullOrWhiteSpace( ClientSecret.Value ) ) context.Error( $"'{context.Path}:ClientSecret' is required." );
        if( TokenEndpointAuthMethod != null
            && TokenEndpointAuthMethod != OidcSchemeOptions.ClientSecretBasic
            && TokenEndpointAuthMethod != OidcSchemeOptions.ClientSecretPost )
        {
            context.Error( $"'{context.Path}:TokenEndpointAuthMethod' must be '{OidcSchemeOptions.ClientSecretBasic}' or '{OidcSchemeOptions.ClientSecretPost}' (or absent: it is chosen from the discovery document)." );
        }
        if( CriticalLifetime < TimeSpan.Zero )
        {
            context.Error( $"'{context.Path}:{nameof( CriticalLifetime )}' = '{CriticalLifetime}': a time span is expected (0 when the scheme never elevates to the Critical level)." );
        }
    }
}

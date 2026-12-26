using CK.Core;
using System;

namespace CK.AppIdentity.AuthCenter;

/// <summary>
/// The settings of a local Authentication Center: its configuration model, <see cref="AuthCenterConfiguration"/> (the
/// "AuthCenter" section of the local party, key by key with its "Defaults"). They are static: the configuration of an
/// application identity never changes at runtime.
/// <para>
/// The other keys of the section are the options of the <see cref="LocalAuthCenterFeatureDriver"/>: the scheme families
/// ("AuthCenter:Oidc", see <see cref="IAuthCenterSchemeFamilyOption"/>) and the other options; any other key is an error
/// (the model is closed: an option whose package is missing is an unknown key). The lifetime of the Critical level is not
/// here: each scheme has its own (see <see cref="IAuthCenterScheme.GetCriticalLifetime(string)"/>).
/// </para>
/// </summary>
public sealed class AuthCenterOptions
{
    /// <summary>
    /// The default options.
    /// </summary>
    public static readonly AuthCenterOptions Default = Create( new AuthCenterConfiguration() );

    AuthCenterOptions( TimeSpan sessionLifetime, TimeSpan tokenLifetime )
    {
        SessionLifetime = sessionLifetime;
        TokenLifetime = tokenLifetime;
    }

    /// <summary>
    /// Gets the lifetime of a session: the <see cref="AuthenticationInfo.Expires"/> of a login. The session slides: each
    /// refresh moves its end to this lifetime after the refresh.
    /// Defaults to 1 day.
    /// </summary>
    public TimeSpan SessionLifetime { get; }

    /// <summary>
    /// Gets the lifetime of a token. Tokens are verified locally (without the session store): a revoked session is
    /// usable until its token expires. Defaults to 10 minutes.
    /// </summary>
    public TimeSpan TokenLifetime { get; }

    /// <summary>
    /// Creates the settings from the (checked) configuration model.
    /// </summary>
    /// <param name="c">The configuration.</param>
    /// <returns>The settings.</returns>
    internal static AuthCenterOptions Create( AuthCenterConfiguration c )
    {
        return new AuthCenterOptions( c.SessionLifetime, c.TokenLifetime );
    }
}

/// <summary>
/// The configuration of a local Authentication Center (the "AuthCenter" section of its "Local"): the lifetimes of its
/// sessions and of the tokens. The other keys of the section are its options: the lifetime of the Critical level is a
/// setting of each scheme (see <see cref="IAuthCenterScheme.GetCriticalLifetime(string)"/>).
/// </summary>
[ConfigurationModel]
public sealed class AuthCenterConfiguration : IConfigurationModel
{
    /// <summary>
    /// Gets the lifetime of a session (it slides on each refresh). Defaults to 1 day.
    /// </summary>
    public TimeSpan SessionLifetime { get; init; } = TimeSpan.FromDays( 1 );

    /// <summary>
    /// Gets the lifetime of the tokens. Defaults to 10 minutes.
    /// </summary>
    public TimeSpan TokenLifetime { get; init; } = TimeSpan.FromMinutes( 10 );

    /// <inheritdoc />
    public void Validate( IConfigurationValidationContext context )
    {
        void Positive( TimeSpan v, string name )
        {
            if( v <= TimeSpan.Zero ) context.Error( $"'{context.Path}:{name}' = '{v}': a positive time span is expected." );
        }
        Positive( SessionLifetime, nameof( SessionLifetime ) );
        Positive( TokenLifetime, nameof( TokenLifetime ) );
        if( TokenLifetime > SessionLifetime )
        {
            context.Error( $"'{context.Path}': the {nameof( TokenLifetime )} ({TokenLifetime}) cannot exceed the {nameof( SessionLifetime )} ({SessionLifetime})." );
        }
    }
}

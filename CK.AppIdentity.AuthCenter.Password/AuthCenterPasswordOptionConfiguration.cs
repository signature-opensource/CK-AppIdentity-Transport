using CK.Core;
using System;

namespace CK.AppIdentity.AuthCenter.Password;

/// <summary>
/// The configuration of the "Password" option of the Authentication Center (its "AuthCenter:Password" section, or
/// <c>"Password": true</c> for the defaults):
/// <code>
/// "AuthCenter": { "Password": { "CriticalLifetime": "00:05:00" } }
/// </code>
/// </summary>
[ConfigurationModel]
public sealed class AuthCenterPasswordOptionConfiguration : IConfigurationModel
{
    /// <summary>
    /// Gets the lifetime of the Critical level after a login with a password: 0 when it never elevates to the Critical level.
    /// Defaults to 5 minutes, at most the session lifetime of the AuthCenter.
    /// </summary>
    public TimeSpan CriticalLifetime { get; init; } = TimeSpan.FromMinutes( 5 );

    /// <inheritdoc />
    public void Validate( IConfigurationValidationContext context )
    {
        if( CriticalLifetime < TimeSpan.Zero )
        {
            context.Error( $"'{context.Path}:{nameof( CriticalLifetime )}' = '{CriticalLifetime}': a time span is expected (0 when the scheme never elevates to the Critical level)." );
        }
    }
}

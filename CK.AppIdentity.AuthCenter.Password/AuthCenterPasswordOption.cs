using CK.Core;
using System;

namespace CK.AppIdentity.AuthCenter.Password;

/// <summary>
/// The "Password" option of the Authentication Center: the "Basic" scheme family (a user name and a password) of every
/// local Authentication Center, the dynamic tenants included. Opt-in: the configuration of the AuthCenter declares it
/// (<c>"AuthCenter": { "Password": true }</c>, or its <see cref="AuthCenterPasswordOptionConfiguration"/>); without it, the scheme is off for a party (it is neither listed nor accepted).
/// <para>
/// The option holds the family only: the login provider of the scheme is the backend's (<c>UserPasswordLoginProvider</c>
/// of CK.DB.User.UserPassword for a SQL Server database, or any other), referenced apart. Without it, the scheme is not
/// available.
/// </para>
/// </summary>
[PartyFeatureOption( "Password" )]
public sealed class AuthCenterPasswordOption : IPartyComponentOption<LocalAuthCenterFeatureDriver>, IAuthCenterSchemeFamilyOption
{
    /// <summary>
    /// The name of the scheme (and of its login provider): "Basic".
    /// </summary>
    public const string Scheme = "Basic";

    readonly TimeSpan _criticalLifetime;

    /// <summary>
    /// Initializes a new <see cref="AuthCenterPasswordOption"/>.
    /// </summary>
    /// <param name="configuration">The configuration, read (key by key along the levels of the party) and validated.</param>
    public AuthCenterPasswordOption( AuthCenterPasswordOptionConfiguration configuration )
    {
        Throw.CheckNotNullArgument( configuration );
        _criticalLifetime = configuration.CriticalLifetime;
    }

    /// <inheritdoc />
    public IAuthCenterScheme CreateFamily( IActivityMonitor monitor, ILocalParty local ) => new AuthCenterPassword( _criticalLifetime );
}

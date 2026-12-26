using CK.Core;
using System;
using System.Collections.Generic;

namespace CK.AppIdentity.AuthCenter;

/// <summary>
/// A family of login schemes of a <see cref="LocalAuthCenter"/> (OpenID Connect, passkeys...). It is a feature of the
/// local party of its Authentication Center (<see cref="IParty.AddFeature(object)"/>): one instance per local
/// Authentication Center, added by the family's package (its own feature driver).
/// <para>
/// The core of the Authentication Center knows no family: it lists their schemes, asks them how long the Critical level
/// lasts, whether an unregistered identity may create an account and, for the remote ones (<see cref="IAuthCenterRemoteScheme"/>), dispatches the
/// generic remote login commands to them.
/// </para>
/// </summary>
public interface IAuthCenterScheme
{
    /// <summary>
    /// Gets the name of the <see cref="CK.Core.ILoginProvider"/> that this family drives ("Oidc" for instance). The
    /// scheme listing shows the <see cref="Schemes"/> instead of this provider name.
    /// </summary>
    string ProviderName { get; }

    /// <summary>
    /// Gets the schemes that this family makes available ("Oidc.Google" for instance).
    /// </summary>
    IEnumerable<string> Schemes { get; }

    /// <summary>
    /// Gets whether an unregistered identity of a scheme of this family may create an account (through the optional
    /// <see cref="CK.Core.IAutoCreateAccountService"/>). A scheme that belongs to no enabled family is not available: it is
    /// neither listed nor accepted.
    /// </summary>
    /// <param name="scheme">One of the <see cref="Schemes"/>.</param>
    /// <returns>True if the account creation is allowed for the scheme.</returns>
    bool AllowsAccountCreation( string scheme );

    /// <summary>
    /// Gets the lifetime of the <see cref="AuthLevel.Critical"/> level after a login with a scheme of this family (the
    /// <see cref="AuthenticationInfo.CriticalExpires"/>): a setting of the scheme. <see cref="TimeSpan.Zero"/> when the
    /// scheme never elevates to the Critical level. A lifetime above the <see cref="AuthCenterOptions.SessionLifetime"/> is
    /// an error: the application doesn't start.
    /// <para>
    /// The Critical level starts with the actual authentication of the user: a login whose authentication is older than
    /// this lifetime (a remote provider that didn't authenticate the user again) is at the <see cref="AuthLevel.Normal"/> level.
    /// </para>
    /// </summary>
    /// <param name="scheme">One of the <see cref="Schemes"/>.</param>
    /// <returns>The lifetime of the Critical level, <see cref="TimeSpan.Zero"/> when the scheme cannot elevate.</returns>
    TimeSpan GetCriticalLifetime( string scheme );
}

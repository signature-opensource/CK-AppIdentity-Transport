using CK.Core;

namespace CK.AppIdentity.AuthCenter;

/// <summary>
/// The configuration model of the Remote side of the "AuthCenter" feature: the <c>"AuthCenterRemote"</c> section of the
/// link to the Authentication Center (see <see cref="RemoteAuthCenterFeatureDriver"/>).
/// </summary>
[ConfigurationModel]
public sealed class AuthCenterRemoteConfiguration : IConfigurationModel
{
    /// <summary>
    /// Gets whether the Authentication Center is used anchored (an <see cref="AnchoredAuthCenter"/>) instead of on its
    /// channel (a <see cref="RemoteAuthCenter"/>). False by default.
    /// <para>
    /// Anchored, a user's proof received directly is read locally: its session is not asked to the Authentication Center
    /// (a logout or a revocation takes effect at the end of the critical window), what is asked to it is sent as routed
    /// commands answered by signed statements, and its keys are verified from its trust anchor
    /// (<c>"Local:KeyManagement:TrustAnchors"</c>, required: without it, the setup fails). It is for a party that has no
    /// channel to its Authentication Center, or that it doesn't trust yet (a party that waits for its enlistment).
    /// </para>
    /// <para>
    /// A trust anchor alone never selects this mode: an anchor is the strongest way to pin any remote, and a party
    /// connected to its Authentication Center keeps asking it about the sessions.
    /// </para>
    /// </summary>
    public bool Anchored { get; init; }
}

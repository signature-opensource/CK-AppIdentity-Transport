using CK.Core;

namespace CK.AppIdentity.AuthCenter;

/// <summary>
/// The "AuthCenter" asymmetric feature (see the asymmetric features of CK.AppIdentity): it is declared by "AuthCenter" in
/// the "Local" section of a local party and by "AuthCenterRemote" on a remote.
/// <list type="bullet">
///   <item>
///   A local party that declares "AuthCenter" <b>is</b> its Authentication Center (the <c>LocalAuthCenterFeatureDriver</c>
///   of CK.AppIdentity.AuthCenter.Local). Its remotes that allow "AuthCenterRemote" are its remotes: they share its
///   <see cref="CrisAuthCenter"/>.
///   </item>
///   <item>
///   A local party that doesn't declare it uses <b>the</b> remote that declares "AuthCenterRemote", if any: this remote is
///   its Authentication Center (the <c>RemoteAuthCenterFeatureDriver</c> of CK.AppIdentity.AuthCenter.Remote). More than
///   one remote that allows "AuthCenterRemote" is a configuration error. A remote added later can be it.
///   </item>
/// </list>
/// The AuthCenter is a <b>singleton</b> asymmetric feature: there is one Authentication Center in a tenant (this is not
/// checked). The two sides can coexist in an application: the "AuthCenter" of a local party gives its role.
/// <para>
/// The local AuthCenter's settings are the "AuthCenter" section of its "Local" (see <c>AuthCenterOptions</c>). The link to
/// a remote Authentication Center says how it is used: <c>"AuthCenterRemote": { "Anchored": true }</c> for an anchored one
/// (see <c>AuthCenterRemoteConfiguration</c>). An "AuthCenter" key on a remote, an "AuthCenterRemote" key in a "Local", a
/// value that is not true, false or a section are configuration errors (the rules of the asymmetric features of
/// CK.AppIdentity). The Authentication Center must have the "KeyManagement" feature: its keys
/// verify the tokens. A remote Authentication Center that is destroyed leaves its local party without authentication:
/// the feature stays (features cannot be removed) and is no more <see cref="CrisAuthCenter.IsAvailable"/>.
/// </para>
/// </summary>
public static class AuthCenterFeature
{
    /// <summary>
    /// The feature name and the name of the settings section of a local Authentication Center (in its "Local"): "AuthCenter".
    /// </summary>
    public const string Name = "AuthCenter";
}

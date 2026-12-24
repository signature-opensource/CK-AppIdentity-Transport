using CK.AppIdentity.AuthCenter;

namespace CK.Setup.AuthCenter;

/// <summary>
/// The configurator's plugin of CK.AppIdentity.AuthCenter.Local: it shows the parties that are an Authentication Center in the architecture of the System
/// (<see cref="AuthCenterAnalyzer"/>).
/// </summary>
public sealed class AuthCenterCKonfPlugin : ICKonfPlugin
{
    /// <inheritdoc />
    public void Register( ICKonfRegistry registry ) => registry.AddAnalyzer<AuthCenterConfiguration>( new AuthCenterAnalyzer() );
}

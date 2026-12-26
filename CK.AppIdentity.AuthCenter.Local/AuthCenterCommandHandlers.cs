using CK.Core;
using CK.Cris;
using CK.IO.Authentication;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

namespace CK.AppIdentity.AuthCenter;

/// <summary>
/// Handles the <see cref="IGetLoginSchemesQCommand"/>: the schemes of the enabled families of the AuthCenter
/// (<see cref="IAuthCenterScheme"/>: "Oidc" as its configured "Oidc.&lt;Suffix&gt;" schemes) whose provider is registered. It is a singleton command:
/// a party whose AuthCenter is remote dispatches it. The session commands are executed by their receiving endpoint
/// (CK.Cris.Authentication): their operations are handled by <see cref="AuthCenterOperationHandlers"/>.
/// </summary>
public sealed class AuthCenterCommandHandlers : ISingletonAutoService
{
    readonly IEnumerable<ILoginProvider> _providers;

    /// <summary>
    /// Initializes the handlers.
    /// </summary>
    /// <param name="providers">The login providers.</param>
    public AuthCenterCommandHandlers( IEnumerable<ILoginProvider> providers )
    {
        _providers = providers;
    }

    /// <summary>
    /// Handles the <see cref="IGetLoginSchemesQCommand"/>: the schemes of the enabled families of the AuthCenter whose login
    /// provider is registered (none without a local AuthCenter), with the lifetime of their Critical level
    /// (see <see cref="IAuthCenterScheme.GetCriticalLifetime(string)"/>).
    /// </summary>
    [CommandHandler]
    public IList<ILoginSchemeInfo> Handle( IActivityMonitor monitor, IGetLoginSchemesQCommand command, CurrentLocalParty localParty, PocoDirectory pocos )
    {
        var center = localParty.LocalParty.GetFeature<LocalAuthCenter>();
        if( center == null ) return [];
        // A scheme is available when an enabled family declares it and its provider is registered.
        var providers = _providers.SelectMany( p => p.ProviderNames ).ToHashSet( StringComparer.OrdinalIgnoreCase );
        return center.SchemeFamilies.Where( f => providers.Contains( f.ProviderName ) )
                                    .SelectMany( f => f.Schemes.Select( n => (Name: n, Family: f) ) )
                                    .DistinctBy( s => s.Name, StringComparer.OrdinalIgnoreCase )
                                    .OrderBy( s => s.Name, StringComparer.OrdinalIgnoreCase )
                                    .Select( s => pocos.Create<ILoginSchemeInfo>( i =>
                                    {
                                        i.Name = s.Name;
                                        i.CriticalLifetime = s.Family.GetCriticalLifetime( s.Name );
                                    } ) )
                                    .ToList();
    }
}

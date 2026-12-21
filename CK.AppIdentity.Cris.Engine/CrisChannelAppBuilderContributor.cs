using CK.AppIdentity.Cris;
using CK.Core;
using CK.Setup.Cris;
using System;
using System.Collections.Generic;
using System.Linq;

[assembly: CK.Setup.AppBuilderContributor( typeof( CK.Setup.CrisChannelAppBuilderContributor ) )]

namespace CK.Setup;

/// <summary>
/// Checks the frontiers of the Cris channels when the App builder reads the "ckonf.jsonc" (so the errors show when the
/// configurator saves), with the Compile views of the parties (<see cref="AppIdentityAppBuilderContributor.DeclaredParty.CompileViews"/>):
/// <list type="bullet">
///   <item>every frontier written at a level of a party that has the channel (its <c>"CrisChannel"</c>, a "Defaults"
///   above it) is valid (<see cref="CrisFrontier"/>) and names "AllExchangeable", "None" or a named frontier of the App
///   (<see cref="CrisAppBuilderContributor.GetFrontiers(AppConfiguration)"/>);</item>
///   <item>a remote (or a remote template) that has the channel has a frontier: there is no implicit frontier;</item>
///   <item>no level writes a <c>"Filter"</c>: the build writes it (<see cref="CrisChannelConfiguration.Filter"/>).</item>
/// </list>
/// The types are checked by the engine (<see cref="CrisChannelEngineAttributeImpl"/>): they need the Poco type system of
/// the App.
/// </summary>
public sealed class CrisChannelAppBuilderContributor : IAppBuilderContributor
{
    readonly AppIdentityAppBuilderContributor _appIdentity;
    readonly CrisAppBuilderContributor _cris;

    /// <summary>
    /// Initializes a new <see cref="CrisChannelAppBuilderContributor"/>.
    /// </summary>
    /// <param name="appIdentity">The contributor of the parties.</param>
    /// <param name="cris">The contributor of the named frontiers.</param>
    public CrisChannelAppBuilderContributor( AppIdentityAppBuilderContributor appIdentity, CrisAppBuilderContributor cris )
    {
        Throw.CheckNotNullArgument( appIdentity );
        Throw.CheckNotNullArgument( cris );
        _appIdentity = appIdentity;
        _cris = cris;
    }

    /// <inheritdoc />
    public bool Contribute( IActivityMonitor monitor, AppBuilderContext context )
    {
        bool success = true;
        foreach( var p in _appIdentity.Parties )
        {
            var named = _cris.GetFrontiers( p.App );
            var appPath = p.App.Configuration.Path;
            var checkedPaths = new HashSet<string>( StringComparer.OrdinalIgnoreCase );
            foreach( var v in p.CompileViews )
            {
                // The view of a party that has the channel (the feature is opt-out).
                var model = v.Get<CrisChannelConfiguration>( "CrisChannel" );
                if( model == null ) continue;
                foreach( var s in v.Party.Features.GetSections( "CrisChannel", "Frontier" ) )
                {
                    if( s == null || !IsInApp( appPath, s.Path ) || !checkedPaths.Add( s.Path ) ) continue;
                    var frontier = CrisFrontier.TryRead( monitor, s );
                    success &= frontier != null && named.CheckNames( monitor, frontier );
                }
                foreach( var s in v.Party.Features.GetSections( "CrisChannel", "Filter" ) )
                {
                    if( s == null || !IsInApp( appPath, s.Path ) || !checkedPaths.Add( s.Path ) ) continue;
                    monitor.Error( $"'{s.Path}' is written by the build (the name of the run time filter of the \"Frontier\"), never by the configuration: remove it." );
                    success = false;
                }
                if( !v.Party.IsLocal && model.Frontier == null )
                {
                    monitor.Error( $"The remote \"{v.Party.Path}\" has the \"CrisChannel\" without a \"Frontier\": it is written in its \"CrisChannel\" or in a \"Defaults\" above it (\"{CrisFrontiers.AllExchangeableName}\" lets every exchangeable type in, \"{CrisFrontiers.NoneName}\" lets no command in)." );
                    success = false;
                }
            }
        }
        return success;
    }

    static bool IsInApp( string appPath, string path ) => path.Length > appPath.Length + 1
                                                          && path[appPath.Length] == ':'
                                                          && path.StartsWith( appPath, StringComparison.OrdinalIgnoreCase );
}

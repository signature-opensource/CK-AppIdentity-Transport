using CK.Core;
using CK.Cris;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;

namespace CK.AppIdentity.Cris;

/// <summary>
/// What the channels need from the Cris models, computed once by the <see cref="CrisChannelFeatureDriver"/> and shared by
/// every <see cref="CrisChannelFeature"/>: nothing is looked up nor reflected per message. The frontiers are computed once
/// per filter (see <see cref="FindFrontier"/>).
/// </summary>
sealed class CrisChannelModels
{
    readonly CrisDirectory _directory;
    readonly IPocoDirectoryExchangeGenerated _filters;
    readonly HashSet<string> _internal;
    readonly HashSet<string> _dispatched;
    readonly ConcurrentDictionary<string, CrisChannelFrontier> _frontiers;

    public CrisChannelModels( CrisDirectory directory, PocoDirectory pocoDirectory )
    {
        _directory = directory;
        _filters = (IPocoDirectoryExchangeGenerated)pocoDirectory;
        _internal = new HashSet<string>();
        _dispatched = new HashSet<string>();
        _frontiers = new ConcurrentDictionary<string, CrisChannelFrontier>( StringComparer.Ordinal );
        foreach( var m in directory.CrisPocoModels )
        {
            if( typeof( IPartyRoutedCommand ).IsAssignableFrom( m.CommandType ) ) RoutedCommand = m;
            if( m.Exposure == CrisExposure.Internal ) _internal.Add( m.PocoName );
            if( !m.IsHandled
                && !typeof( ICommandTargetParty ).IsAssignableFrom( m.CommandType )
                && !typeof( ICommandEndpointOnly ).IsAssignableFrom( m.CommandType ) )
            {
                _dispatched.Add( m.PocoName );
            }
        }
    }

    /// <summary>
    /// Gets the Cris directory.
    /// </summary>
    public CrisDirectory Directory => _directory;

    /// <summary>
    /// Gets the model of the <see cref="IPartyRoutedCommand"/>, null when it is not registered.
    /// </summary>
    public ICrisPocoModel? RoutedCommand { get; private set; }

    /// <summary>
    /// Gets whether a name is the one of an <see cref="CrisExposure.Internal"/> model of this application.
    /// </summary>
    public bool IsInternal( string name ) => _internal.Contains( name );

    /// <summary>
    /// Gets whether a name is the one of a command that has no local handler and is dispatched (neither a party command,
    /// routed by its target, nor an endpoint-only one): it must be accepted by one remote only.
    /// </summary>
    public bool IsDispatched( string name ) => _dispatched.Contains( name );

    /// <summary>
    /// Gets the frontier of the channel of a remote: the run time filter whose name the build burnt in place of its
    /// "CrisChannel:Frontier" (read through the "Defaults" above it, a remote declared at run time has the one of its
    /// template or of its "Defaults"). Without a frontier, or when its value is not the name of a filter of this
    /// application, the remote is refused: an error is logged and null is returned.
    /// </summary>
    /// <param name="monitor">The monitor that receives the error.</param>
    /// <param name="remote">The remote.</param>
    /// <param name="model">The configuration of its channel.</param>
    /// <returns>The frontier, null when the remote is refused.</returns>
    public CrisChannelFrontier? FindFrontier( IActivityMonitor monitor, IRemoteParty remote, CrisChannelConfiguration model )
    {
        var value = model.Frontier;
        // An empty value ("" or {}) writes nothing.
        if( value == null || (string.IsNullOrEmpty( value.Value ) && !value.GetChildren().Any()) )
        {
            monitor.Error( $"The remote '{remote.FullName}' has the \"CrisChannel\" without a \"Frontier\": its channel is not created. A frontier is written in its \"CrisChannel\" or in a \"Defaults\" above it (\"AllExchangeable\" lets every exchangeable type in)." );
            return null;
        }
        // The build replaces a frontier by the name of its filter: a value that is not a name was not compiled.
        var name = value.Value;
        var filter = value.GetChildren().Any()
                        ? null
                        : _filters.RuntimeFilters.FirstOrDefault( f => f.Name == name );
        if( filter == null )
        {
            monitor.Error( $"The \"CrisChannel:Frontier\" of the remote '{remote.FullName}' (at '{value.Path}') is not a frontier compiled by the build: its channel is not created. The build compiles the frontiers that the configuration writes; a remote declared at run time takes the frontier of its template or of the \"Defaults\" above it." );
            return null;
        }
        return _frontiers.GetOrAdd( filter.Name, static ( _, a ) => new CrisChannelFrontier( a.Models, a.Filter ), (Models: this, Filter: filter) );
    }

    /// <summary>
    /// The rule of the channel, without the frontier (see <see cref="CrisChannelFrontier.IsAcceptedFromRemote(ICrisPocoModel, bool)"/>).
    /// </summary>
    public bool IsAcceptedFromRemote( ICrisPocoModel model, bool insideSystem )
    {
        // The routed command has no handler: the channel handles it (see IPartyRoutedCommand). It is [Internal].
        if( model.PocoName == RoutedCommand?.PocoName ) return insideSystem;
        return model.Kind is CrisPocoKind.Command or CrisPocoKind.CommandWithResult
               && model.IsHandled
               && model.Exposure switch
               {
                   CrisExposure.Public => true,
                   CrisExposure.Internal => insideSystem,
                   _ => false
               };
    }
}

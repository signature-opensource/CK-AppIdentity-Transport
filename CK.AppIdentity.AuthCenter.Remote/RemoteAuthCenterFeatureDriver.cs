using CK.AppIdentity.Cris;
using CK.AppIdentity.KeyManagement;
using CK.AppIdentity.TransportLayer;
using CK.Core;
using CK.IO.AuthCenter;
using System;
using System.Threading.Tasks;

namespace CK.AppIdentity.AuthCenter;

/// <summary>
/// The Remote side of the "AuthCenter" asymmetric feature (see <see cref="AuthCenterFeature"/>): a local party that doesn't
/// allow "AuthCenter" (in its "Local") uses <b>the</b> remote that allows "AuthCenterRemote", if any: this remote is its
/// Authentication Center. A remote added later can be it. A local party that allows "AuthCenter" is ignored
/// (CK.AppIdentity.AuthCenter.Local handles it).
/// <para>
/// The model of the link (<see cref="AuthCenterRemoteConfiguration"/>) selects the mode in which the Authentication Center
/// is used:
/// <list type="bullet">
///   <item>by default, on its channel: the local party gets a <see cref="CrisAuthCenter"/> (shared with this remote) and a
///   <see cref="RemoteAuthCenter"/> (the Authentication Center is asked about the session of every proof);</item>
///   <item>
///   <c>"AuthCenterRemote": { "Anchored": true }</c>: the Authentication Center must have a trust anchor, the local party
///   gets a <see cref="CrisAuthCenter"/> and an <see cref="AnchoredAuthCenter"/> (a proof received directly is read
///   locally, what the local party asks the Authentication Center is sent to it as routed commands answered by signed
///   statements). A trust anchor alone never selects this mode.
///   </item>
/// </list>
/// Both modes send commands on the Cris channel of the link (the routed commands too): this feature requires it, a remote
/// that declares "AuthCenterRemote" and turns its "CrisChannel" off is an error.
/// </para>
/// </summary>
[PartyFeature( AuthCenterFeature.Name, Side = FeatureSide.Remote )]
[Requires<CrisChannelFeatureDriver>]
public sealed class RemoteAuthCenterFeatureDriver : ApplicationIdentityFeatureDriver<AuthCenterRemoteConfiguration>
{
    readonly AnchoredKeyDirectory _directory;
    readonly PartyRoutedCommandSender _sender;
    readonly IServiceProvider _services;

    /// <summary>
    /// Initializes a new <see cref="RemoteAuthCenterFeatureDriver"/>.
    /// </summary>
    /// <param name="s">The application identity service.</param>
    /// <param name="keys">
    /// The key management: the keys of the Authentication Center verify its tokens (it must be set up before this driver).
    /// </param>
    /// <param name="directory">The key directory: the keys of an anchored Authentication Center.</param>
    /// <param name="sender">The sender of what is asked to an anchored Authentication Center.</param>
    /// <param name="services">
    /// The root services: the <see cref="AnchoredAuthCenter"/> sends its queries from its own scope.
    /// </param>
    public RemoteAuthCenterFeatureDriver( ApplicationIdentityService s,
                                          KeyManagementFeatureDriver keys,
                                          AnchoredKeyDirectory directory,
                                          PartyRoutedCommandSender sender,
                                          IServiceProvider services )
        : base( s )
    {
        _directory = directory;
        _sender = sender;
        _services = services;
    }

    /// <inheritdoc />
    protected override async Task<bool> SetupAsync( FeatureLifetimeContext context )
    {
        bool success = true;
        foreach( var local in context.GetAllLocals() )
        {
            success &= await PlugAsync( context, local ).ConfigureAwait( false );
        }
        return success;
    }

    /// <inheritdoc />
    protected override Task<bool> SetupDynamicRemoteAsync( FeatureLifetimeContext context, IOwnedParty party )
    {
        if( party is ILocalParty local )
        {
            return PlugAsync( context, local );
        }
        var remote = (IRemoteParty)party;
        var owner = remote.Owner;
        if( IsAllowedFeature( owner ) || !IsAllowedFeature( remote ) ) return Task.FromResult( true );
        // A remote added later can be the AuthCenter of its local party (it is not yet in the Remotes of its local
        // party): the local party can use only one.
        if( owner.GetFeature<CrisAuthCenter>() is CrisAuthCenter existing )
        {
            context.Monitor.Error( $"'{remote}' declares the 'AuthCenterRemote' feature but '{owner}' already uses the AuthCenter '{existing.AuthCenter}': "
                                   + $"a local party can use only one remote AuthCenter." );
            return Task.FromResult( false );
        }
        return AttachAsync( context, owner, remote );
    }

    Task<bool> AttachAsync( FeatureLifetimeContext context, ILocalParty local, IRemoteParty authCenter )
    {
        return GetModel( authCenter ).Anchored
                ? AttachAnchoredAsync( context.Monitor, authCenter )
                : AttachChannelAsync( context, local, authCenter );
    }

    /// <inheritdoc />
    protected override Task TeardownDynamicRemoteAsync( FeatureLifetimeContext context, IOwnedParty party )
    {
        // A destroyed tenant domain takes its AuthCenter (and all its remotes) with it: its System list stops.
        // A destroyed remote that is the AuthCenter of a living local party is an issue.
        if( party is ILocalParty local )
        {
            Teardown( local );
        }
        else if( party is IRemoteParty remote
            && remote.Owner.GetFeature<CrisAuthCenter>() is CrisAuthCenter f
            && f.AuthCenter == remote )
        {
            context.Monitor.Error( $"The AuthCenter '{remote}' has been destroyed: authentication is no more available for '{remote.Owner}'." );
        }
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    protected override Task TeardownAsync( FeatureLifetimeContext context )
    {
        foreach( var local in context.GetAllLocals() )
        {
            Teardown( local );
        }
        return Task.CompletedTask;
    }

    // The System list of a local party whose AuthCenter is a remote or anchored one (the Local side detaches its own).
    static void Teardown( ILocalParty local )
    {
        if( local.GetFeature<RemoteAuthCenter>() != null || local.GetFeature<AnchoredAuthCenter>() != null )
        {
            local.GetFeature<AuthCenterSystemList>()?.Detach();
        }
    }

    async Task<bool> PlugAsync( FeatureLifetimeContext context, ILocalParty local )
    {
        if( IsAllowedFeature( local ) ) return true;
        if( !TryGetFeatureRemote( context.Monitor, local, out var authCenter ) ) return false;
        // Already plugged (a dynamic tenant domain and its remotes).
        if( authCenter == null || local.GetFeature<CrisAuthCenter>() != null ) return true;
        return await AttachAsync( context, local, authCenter ).ConfigureAwait( false );
    }

    async Task<bool> AttachAnchoredAsync( IActivityMonitor monitor, IRemoteParty authCenter )
    {
        var center = CrisAuthCenter.TryCreateAnchored( monitor, authCenter, _directory );
        if( center == null ) return false;
        var anchored = new AnchoredAuthCenter( center, _sender, _services );
        authCenter.Owner.AddFeature( anchored );
        await AuthCenterSystemList.PlugAsync( monitor,
                                              center,
                                              m => anchored.SendAsync( m, pocos => pocos.Create<IGetSystemListQCommand>(), "ask the System list" ) ).ConfigureAwait( false );
        return true;
    }

    async Task<bool> AttachChannelAsync( FeatureLifetimeContext context, ILocalParty local, IRemoteParty authCenter )
    {
        var monitor = context.Monitor;
        var center = CrisAuthCenter.TryCreate( monitor, local, authCenter );
        if( center == null ) return false;
        local.AddFeature( new RemoteAuthCenter( center ) );
        await AuthCenterSystemList.PlugAsync( monitor, center, async m =>
        {
            var channel = authCenter.GetFeature<CrisChannelFeature>();
            if( channel == null ) return null;
            return (await channel.SendCommand( m, channel.PocoDirectory.Create<IGetSystemListQCommand>(), timeout: ChannelCrisRemoteDispatcher.Timeout )
                                 .ExecutedCommand.ConfigureAwait( false )).Result;
        } ).ConfigureAwait( false );
        return true;
    }
}

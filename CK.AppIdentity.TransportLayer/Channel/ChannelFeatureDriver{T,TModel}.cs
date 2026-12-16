using CK.Core;
using System.Threading.Tasks;

namespace CK.AppIdentity.TransportLayer;

/// <summary>
/// Base class for the drivers of a <see cref="ChannelFeature"/> that has a configuration model: one driver for all the
/// remotes, one model per remote (see <see cref="ApplicationIdentityFeatureDriver{TModel}.GetModel(IParty)"/>), read along
/// its levels (the remote, then the "Defaults" above it). Otherwise, this is a <see cref="ChannelFeatureDriver{T}"/>.
/// <para>
/// A channel requires Transport in the same party: a concrete driver declares <c>[Requires&lt;TransportFeatureDriver&gt;]</c>
/// (the scope check reads the attributes of the concrete type, not the inherited ones).
/// </para>
/// </summary>
/// <typeparam name="T">The channel feature.</typeparam>
/// <typeparam name="TModel">The configuration model of the channel.</typeparam>
[CKTypeDefiner]
public abstract class ChannelFeatureDriver<T, TModel> : ApplicationIdentityFeatureDriver<TModel>
    where T : ChannelFeature
    where TModel : class
{
    /// <summary>
    /// Initializes a new <see cref="ChannelFeatureDriver{T, TModel}"/>.
    /// </summary>
    /// <param name="transport">The transport feature.</param>
    protected ChannelFeatureDriver( TransportFeatureDriver transport )
        : base( transport.ApplicationIdentityService )
    {
        ChannelDrivers.CheckFeatureName( this );
    }

    protected override Task<bool> SetupAsync( FeatureLifetimeContext context ) => Task.FromResult( ChannelDrivers.PlugAll<T>( this, context, TryCreateChannel ) );

    protected override Task<bool> SetupDynamicRemoteAsync( FeatureLifetimeContext context, IOwnedParty remote ) => Task.FromResult( ChannelDrivers.PlugAll<T>( this, context, TryCreateChannel ) );

    protected override Task TeardownAsync( FeatureLifetimeContext context )
    {
        ChannelDrivers.TeardownAll<T>( context );
        return Task.CompletedTask;
    }

    protected override Task TeardownDynamicRemoteAsync( FeatureLifetimeContext context, IOwnedParty remote )
    {
        ChannelDrivers.TeardownAll<T>( context );
        return Task.CompletedTask;
    }

    /// <summary>
    /// This is called when the feature is allowed on the remote and the <see cref="TransportFeature"/> is available:
    /// a configured <typeparamref name="T"/> feature should be created if possible. The model of the remote is
    /// <c>GetModel( transport.Party )</c>.
    /// </summary>
    /// <param name="context">The initialization context that exposes the monitor to use and its trampoline if needed.</param>
    /// <param name="transport">The transport feature of the party.</param>
    /// <param name="channel">Channel feature to be added to the <see cref="TransportFeature.Party"/>.</param>
    /// <returns>True on success (even if <paramref name="channel"/> is null), false if the whole configuration must fail.</returns>
    abstract protected bool TryCreateChannel( FeatureLifetimeContext context,
                                              TransportFeature transport,
                                              out T? channel );
}

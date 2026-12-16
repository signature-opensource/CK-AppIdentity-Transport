using CK.Core;
using System.Threading.Tasks;

namespace CK.AppIdentity.TransportLayer;

/// <summary>
/// Base class for the drivers of a <see cref="ChannelFeature"/> that has no configuration model (see
/// <see cref="ChannelFeatureDriver{T, TModel}"/> for one that has it).
/// <para>
/// A channel requires Transport in the same party: a concrete driver declares <c>[Requires&lt;TransportFeatureDriver&gt;]</c>
/// (the scope check reads the attributes of the concrete type, not the inherited ones), so that the scope of a party that
/// allows the channel without Transport is invalid (checked by the engine at build time and at start).
/// </para>
/// </summary>
[CKTypeDefiner]
public abstract class ChannelFeatureDriver<T> : ApplicationIdentityFeatureDriver where T : ChannelFeature
{
    /// <summary>
    /// Initializes a new <see cref="ChannelFeatureDriver{T}"/>.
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
    /// a configured <see cref="T"/> feature should be created if possible.
    /// </summary>
    /// <param name="context">The initialization context that exposes the monitor to use and its trampoline if needed.</param>
    /// <param name="transport">The transport feature of the party.</param>
    /// <param name="channel">Channel feature to be added to the <see cref="TransportFeature.Party"/>.</param>
    /// <returns>True on success (even if <paramref name="channel"/> is null), false if the whole configuration must fail.</returns>
    abstract protected bool TryCreateChannel( FeatureLifetimeContext context,
                                              TransportFeature transport,
                                              out T? channel );
}

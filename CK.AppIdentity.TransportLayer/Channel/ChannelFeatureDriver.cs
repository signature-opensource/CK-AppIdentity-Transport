using CK.Core;
using System;
using System.Linq;
using System.Threading.Tasks;

namespace CK.AppIdentity.TransportLayer;

/// <summary>
/// Base class for <see cref="ChannelFeature"/> drivers.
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
        if( FeatureName.Length <= 7 || !FeatureName.EndsWith( "Channel" ) )
        {
            Throw.InvalidOperationException( $"Feature '{FeatureName}' is a transport channel: it must end with 'Channel'. Type '{GetType():C}' must be renamed." );
        }
    }

    protected override Task<bool> SetupAsync( FeatureLifetimeContext context )
    {
        bool success = true;
        foreach( var r in context.GetAllRemotes().Where( IsAllowedFeature ) )
        {
            success &= PlugFeature( context, r );
        }
        return Task.FromResult( success );
    }

    protected override Task<bool> SetupDynamicRemoteAsync( FeatureLifetimeContext context, IOwnedParty remote )
    {
        bool success = true;
        foreach( var r in context.GetAllRemotes().Where( IsAllowedFeature ) )
        {
            success &= PlugFeature( context, r );
        }
        return Task.FromResult( success );
    }

    bool PlugFeature( FeatureLifetimeContext context, IRemoteParty r )
    {
        Throw.DebugAssert( r.DomainName != CoreApplicationIdentity.DefaultDomainName );
        var transport = r.GetFeature<TransportFeature>();
        // No Transport implies no communication: the requirement is declared, the scope of the party is checked before.
        if( transport == null )
        {
            context.Monitor.Error( $"No Transport feature available on '{r.FullName}': the feature '{FeatureName}' requires it ([Requires<TransportFeatureDriver>] on '{GetType().Name}')." );
            return false;
        }
        if( transport.Party != r )
        {
            context.Monitor.Fatal( $"Transport feature mismatch on '{r.FullName}': its transport is bound to '{transport.Party.FullName}'. Feature '{FeatureName}' cannot be setup." );
            return false;
        }
        // If TryCreateChannel returns false, this is an error.
        if( !TryCreateChannel( context, transport, out var channel ) ) return false;
        // But there may be no error and no channel.
        if( channel != null )
        {
            // RegisterChannel on the TransportFeature allocates the protocol number
            // for the channel.
            if( !transport.RegisterChannel( context.Monitor,
                                            channel,
                                            FeatureName,
                                            channel.OverrideProtocolName ?? FeatureName.Substring( 0, FeatureName.Length - 7 ),
                                            channel.Versions,
                                            channel.MaxIncomingMessageLength ) )
            {
                return false;
            }
            r.AddFeature( channel );
        }
        return true;
    }

    protected override Task TeardownAsync( FeatureLifetimeContext context )
    {
        TeardownChannels( context );
        return Task.CompletedTask;
    }

    protected override Task TeardownDynamicRemoteAsync( FeatureLifetimeContext context, IOwnedParty remote )
    {
        TeardownChannels( context );
        return Task.CompletedTask;
    }

    void TeardownChannels( FeatureLifetimeContext context )
    {
        foreach( var r in context.GetAllRemotes() )
        {
            var t = r.GetFeature<T>();
            if( t == null ) continue;
            try
            {
                t.Teardown( context );
            }
            catch( Exception ex )
            {
                // One failing channel must not prevent the others from being torn down.
                context.Monitor.Error( ActivityMonitor.Tags.ToBeInvestigated,
                                       $"Unhandled error in {t.GetType():C}.Teardown for '{r.FullName}'. Continuing teardown.", ex );
            }
        }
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

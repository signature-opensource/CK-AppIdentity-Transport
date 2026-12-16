using CK.Core;
using System;
using System.Linq;

namespace CK.AppIdentity.TransportLayer;

/// <summary>
/// The plugging of the channels, shared by <see cref="ChannelFeatureDriver{T}"/> and <see cref="ChannelFeatureDriver{T, TModel}"/>.
/// </summary>
static class ChannelDrivers
{
    internal delegate bool ChannelFactory<T>( FeatureLifetimeContext context, TransportFeature transport, out T? channel ) where T : ChannelFeature;

    internal static void CheckFeatureName( ApplicationIdentityFeatureDriver driver )
    {
        var name = driver.FeatureName;
        if( name.Length <= 7 || !name.EndsWith( "Channel" ) )
        {
            Throw.InvalidOperationException( $"Feature '{name}' is a transport channel: it must end with 'Channel'. Type '{driver.GetType():C}' must be renamed." );
        }
    }

    internal static bool PlugAll<T>( ApplicationIdentityFeatureDriver driver, FeatureLifetimeContext context, ChannelFactory<T> factory ) where T : ChannelFeature
    {
        bool success = true;
        foreach( var r in context.GetAllRemotes().Where( driver.IsAllowedFeature ) )
        {
            success &= Plug( driver, context, r, factory );
        }
        return success;
    }

    static bool Plug<T>( ApplicationIdentityFeatureDriver driver, FeatureLifetimeContext context, IRemoteParty r, ChannelFactory<T> factory ) where T : ChannelFeature
    {
        Throw.DebugAssert( r.DomainName != CoreApplicationIdentity.DefaultDomainName );
        var featureName = driver.FeatureName;
        var transport = r.GetFeature<TransportFeature>();
        // No Transport implies no communication: the requirement is declared, the scope of the party is checked before.
        if( transport == null )
        {
            context.Monitor.Error( $"No Transport feature available on '{r.FullName}': the feature '{featureName}' requires it ([Requires<TransportFeatureDriver>] on '{driver.GetType().Name}')." );
            return false;
        }
        if( transport.Party != r )
        {
            context.Monitor.Fatal( $"Transport feature mismatch on '{r.FullName}': its transport is bound to '{transport.Party.FullName}'. Feature '{featureName}' cannot be setup." );
            return false;
        }
        // If the factory returns false, this is an error.
        if( !factory( context, transport, out var channel ) ) return false;
        // But there may be no error and no channel.
        if( channel != null )
        {
            // RegisterChannel on the TransportFeature allocates the protocol number
            // for the channel.
            if( !transport.RegisterChannel( context.Monitor,
                                            channel,
                                            featureName,
                                            channel.OverrideProtocolName ?? featureName.Substring( 0, featureName.Length - 7 ),
                                            channel.Versions,
                                            channel.MaxIncomingMessageLength ) )
            {
                return false;
            }
            r.AddFeature( channel );
        }
        return true;
    }

    internal static void TeardownAll<T>( FeatureLifetimeContext context ) where T : ChannelFeature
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
}

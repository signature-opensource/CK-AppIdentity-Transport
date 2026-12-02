using CK.Core;
using System.Collections.Generic;
using System.Linq;
using System;

namespace CK.AppIdentity.TransportLayer;

public partial class TransportFeatureDriver
{
    // The path of the configuration of a party, for the messages: the "Local" section of a local party (the root or a
    // tenant domain), the section of a remote. A party without its own section (configured by the "Defaults" only) is
    // named by its full name.
    static string PartyConfigurationPath( IParty party )
        => (party is ILocalParty local ? local.LocalConfiguration.Features : ((IRemoteParty)party).Configuration.Features).Owner?.Path
           ?? party.FullName.Path;

    static readonly TransportConfiguration _defaultModel = new();

    // The model of a party (read along its levels): the defaults when the feature is not allowed on it.
    TransportConfiguration Model( IParty party ) => IsAllowedFeature( party ) ? GetModel( party ) : _defaultModel;

    // The configuration path of the "Transport" section of a party (for the errors).
    static string TransportPath( IParty party ) => $"{PartyConfigurationPath( party )}:Transport";

    bool ResolveAdresses( IActivityMonitor monitor,
                          IRemoteParty r,
                          out IReadOnlyCollection<TransportTypeAddress>? listen,
                          out TransportTypeAddress? target )
    {
        // If the Address is set, it must be parseable.
        var a = r.Address;
        if( a != null )
        {
            listen = null;
            target = ParseTypedAddress( monitor, a, $"{PartyConfigurationPath( r )}:Address" );
            return target != null;
        }
        // No Address: lookup for the ListeningAddress.
        // ReadListeningAddresses returns true if no error occurred but the address map can be null.
        target = null;
        listen = ResolveListeningAddresses( monitor, r );
        return listen != null;
    }

    IReadOnlyCollection<TransportTypeAddress>? ResolveListeningAddresses( IActivityMonitor monitor, IParty party )
    {
        var model = Model( party );
        if( !ReadListeningAddresses( monitor, model, TransportPath( party ), out var available ) )
        {
            return null;
        }
        Throw.DebugAssert( "If there is a map, it is not empty.", available == null || available.Count > 0 );
        // If there is a single listening address, we are done: there is no ambiguity.
        if( available != null && available.Count == 1 )
        {
            return available.Values;
        }
        // If there is no "ListeningAddress" at all, consider the default tcp listening address
        // bound to the root ApplicationIdentityService configuration.
        const string rootConfiguration = "AppIdentity";
        if( available == null )
        {
            var tcpDef = _tcp.DefaultListeningAddress;
            Throw.DebugAssert( tcpDef != null );
            return new[] { new TransportTypeAddress( _tcp, rootConfiguration, tcpDef ) };
        }
        // If there is more than one type of Transport, inject the defaults of all transport type (if supported and
        // if no address exist for them) and let "ListeningTypes" decides or use the 'all' if "ListeningTypes" is missing.
        foreach( var t in _transportTypes )
        {
            if( !available.ContainsKey( t ) )
            {
                var def = t.DefaultListeningAddress;
                if( def != null )
                {
                    available.Add( t, new TransportTypeAddress( t, rootConfiguration, def ) );
                }
            }
        }
        // Handling "ListeningTypes". This normally applies to Remote (not to a Local party) but this doesn't
        // cost much to equally applies it a Local configuration level: this enables a transport Type to be an
        // "opt-in one"... It's overkill but corresponds to simpler code.
        if( model.ListeningTypes == null )
        {
            monitor.Warn( $"No \"Transport:ListeningTypes\" configuration for Party '{party.FullName}'. " +
                          $"Using all available ListeningAddress: {available.Values.Select( a => a.ToString() ).Concatenate()}." );
            return available.Values;
        }
        // The model refuses an empty list.
        var listeningTypeNames = model.ListeningTypes.Distinct( StringComparer.OrdinalIgnoreCase );
        var listeningTypesPath = $"{TransportPath( party )}:ListeningTypes";
        // Detecting invalid or unavailable type names and the 'all' occurrence,
        // or builds the set of final TransportTypeAddress.
        List<TransportTypeAddress>? final = null;
        foreach( var t in listeningTypeNames )
        {
            if( t.Equals( "all", StringComparison.OrdinalIgnoreCase ) )
            {
                return available.Values;
            }
            var exist = available.Values.FirstOrDefault( exist => exist.Type.TypeName.Equals( t, StringComparison.OrdinalIgnoreCase ) );
            if( exist == null )
            {
                monitor.Error( $"Invalid value '{t}' in '{listeningTypesPath}' for Party '{party.FullName}'.{Environment.NewLine}" +
                               $"Available transport types here are: '{available.Values.Select( t => t.Type.TypeName ).Concatenate( "','" )}'." );
                return null;
            }
            final ??= new List<TransportTypeAddress>();
            final.Add( exist );
        }
        return final;
    }

    // The listening addresses of the model: one per transport type (its key), merged along the levels by the model.
    bool ReadListeningAddresses( IActivityMonitor monitor,
                                 TransportConfiguration model,
                                 string path,
                                 out Dictionary<ITransportTypeService, TransportTypeAddress>? result )
    {
        result = null;
        if( model.ListeningAddress == null ) return true;
        foreach( var (typeName, address) in model.ListeningAddress )
        {
            var entryPath = $"{path}:ListeningAddress:{typeName}";
            var type = _transportTypes.FirstOrDefault( t => t.TypeName.Equals( typeName, StringComparison.OrdinalIgnoreCase ) );
            if( type == null )
            {
                monitor.Error( $"Invalid '{entryPath}': the transport type '{typeName}' is not available (available types are: '{_transportTypes.Select( t => t.TypeName ).Concatenate( "', '" )}')." );
                return false;
            }
            var parsed = type.ParseAddress( monitor, address, entryPath );
            if( parsed == null ) return false;
            if( !TransportTypeService.IsListeningEndPoint( parsed.TypedAddress ) )
            {
                monitor.Error( $"Invalid '{entryPath}' = '{address}': a listening address is an IP address (the interface to bind: '0.0.0.0', '[::]'), not a host name." );
                return false;
            }
            result ??= new Dictionary<ITransportTypeService, TransportTypeAddress>();
            result[type] = parsed;
        }
        return true;
    }

    TransportTypeAddress? ParseTypedAddress( IActivityMonitor monitor, string s, string path )
    {
        ITransportTypeService? transport = null;
        ReadOnlySpan<char> typed = s.AsSpan();
        // The prefix is matched against the registered type names rather than by cutting at the first
        // ':'. That colon is just as likely to be the PORT separator: cutting there made
        // "127.0.0.1:37120" fail with "Transport type '127.0.0.1' not found", and an IPv6 literal
        // "[::1]:37121" fail with type "[". Both are documented as valid in TransportLayer/README.md,
        // and an unprefixed address means tcp:.
        int idx = s.IndexOf( ':' );
        if( idx > 0 )
        {
            var p = s.AsSpan( 0, idx );
            foreach( var t in _transportTypes )
            {
                if( p.Equals( t.TypeName, StringComparison.OrdinalIgnoreCase ) )
                {
                    typed = s.AsSpan( idx + 1 );
                    transport = t;
                    break;
                }
            }
        }
        if( transport == null )
        {
            // No known prefix: the whole string is a tcp: address, port separator and all.
            transport = _tcp;
            typed = s.AsSpan();
        }
        return transport.ParseAddress( monitor, typed, path );
    }

}

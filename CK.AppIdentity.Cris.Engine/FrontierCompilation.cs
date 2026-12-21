using CK.AppIdentity;
using CK.AppIdentity.Cris;
using CK.Core;
using CK.Cris;
using CK.Setup.Cris;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Nodes;

namespace CK.Setup;

/// <summary>
/// The compilation of the frontiers of the Cris channels of an App (see <see cref="CrisChannelEngineAttributeImpl"/>).
/// </summary>
sealed class FrontierCompilation
{
    const string FeatureName = "CrisChannel";
    const string FrontierKey = "Frontier";
    const string FilterKey = "Filter";

    // The channel's protocol is never written in a frontier: its types are added to every compiled filter.
    static readonly Type[] _protocol = [typeof( ICrisCallEnvelope ), typeof( ICrisCallResult ), typeof( ICrisResultError ), typeof( IPartyRoutedCommand )];

    readonly string _appPath;
    readonly ICrisDirectoryServiceEngine _directory;
    readonly PocoSerializationLayer _layer;
    readonly CompiledConfigurationBuilder _compiled;
    readonly CrisFrontierCompiler _compiler;
    readonly IPocoType[] _protocolTypes;
    // The compiled filters by name.
    readonly Dictionary<string, IPocoTypeSet> _filters;
    // Each written frontier by its path: null when it is invalid (its error is logged).
    readonly Dictionary<string, Written?> _written;
    readonly Dictionary<string, RemoteFrontier> _remotes;

    sealed record Written( CrisFrontier Frontier, string Filter );

    sealed record RemoteFrontier( string Remote, bool IsTemplate, bool? InsideSystem, string Frontier, List<(string Command, string Reason)> Refused );

    public FrontierCompilation( string appPath,
                                ICrisDirectoryServiceEngine directory,
                                PocoSerializationLayer layer,
                                CompiledConfigurationBuilder compiled,
                                CrisFrontierCompiler compiler )
    {
        _appPath = appPath;
        _directory = directory;
        _layer = layer;
        _compiled = compiled;
        _compiler = compiler;
        _protocolTypes = _protocol.Select( t => compiler.TypeSystem.FindByType( t ) ).Where( t => t != null ).ToArray()!;
        _filters = new Dictionary<string, IPocoTypeSet>( StringComparer.Ordinal );
        _written = new Dictionary<string, Written?>( StringComparer.OrdinalIgnoreCase );
        _remotes = new Dictionary<string, RemoteFrontier>( StringComparer.OrdinalIgnoreCase );
    }

    /// <summary>
    /// Gets whether a remote of the App has a channel (with a valid frontier).
    /// </summary>
    public bool HasChannels => _remotes.Count > 0;

    /// <summary>
    /// Compiles the frontiers written at the levels of the parties that have the channel (as the App builder burns them),
    /// and checks the frontier of each remote. A fleet App has the same sections for each of its instances.
    /// </summary>
    /// <param name="c">The resolved party.</param>
    public void Add( IActivityMonitor monitor, AppIdentityResolution c )
    {
        var inside = GetInsideSystem( c );
        foreach( var p in PartySection.GetAll( c ) )
        {
            // The channel is opt-out: a party has it unless it is turned off ("CrisChannel": false).
            if( !p.Features.IsAllowedFeature( FeatureName, isAllowedByDefault: true ) ) continue;
            var levels = p.Features.GetSections( FeatureName, FrontierKey ).Where( s => s != null && IsInApp( s.Path ) ).ToList();
            foreach( var s in levels ) Compile( monitor, s! );
            if( p.IsLocal || _remotes.ContainsKey( p.Path ) ) continue;
            if( levels.Count == 0 )
            {
                monitor.Error( $"The remote \"{p.Path}\" has the \"{FeatureName}\" without a \"{FrontierKey}\": it is written in its \"{FeatureName}\" or in a \"Defaults\" above it (\"{CrisFrontiers.AllExchangeableName}\" lets every exchangeable type in, \"{CrisFrontiers.NoneName}\" lets no command in)." );
                continue;
            }
            var nearest = levels[0]!;
            if( _written[nearest.Path] is not Written w ) continue;
            bool? insideSystem = p.IsTemplate ? null : inside.TryGetValue( p.Path, out var i ) ? i : null;
            var remote = new RemoteFrontier( Relative( p.Path ), p.IsTemplate, insideSystem, w.Filter, new List<(string, string)>() );
            _remotes.Add( p.Path, remote );
            CheckNamedCommands( monitor, p, w.Frontier, remote );
        }
    }

    void Compile( IActivityMonitor monitor, ImmutableConfigurationSection value )
    {
        if( _written.ContainsKey( value.Path ) ) return;
        _written.Add( value.Path, null );
        var frontier = CrisFrontier.TryRead( monitor, value );
        if( frontier == null || !_compiler.Frontiers.CheckNames( monitor, frontier ) ) return;
        // A name is its own filter; an inline frontier is named after the section that holds its "CrisChannel" (its path
        // has ':', a name has none: they never collide).
        string name;
        if( frontier.Name is string n )
        {
            name = _compiler.Frontiers.GetFilterName( n );
        }
        else
        {
            var path = value.Path;
            name = CrisFrontiers.FilterPrefix + Relative( path[..path.LastIndexOf( ':', path.LastIndexOf( ':' ) - 1 )] );
        }
        if( !_filters.ContainsKey( name ) )
        {
            IPocoTypeSet? set;
            if( name == CrisFrontiers.AllExchangeableName )
            {
                // The serialization layer has it: it has every exchangeable type, the protocol included.
                set = _compiler.TypeSystem.SetManager.AllExchangeable;
            }
            else
            {
                set = _compiler.TryCompile( monitor, frontier );
                if( set == null ) return;
                set = set.Include( _protocolTypes );
                if( !_layer.RegisterExchangeableRuntimeFilter( monitor, name, set ) ) return;
            }
            _filters.Add( name, set );
        }
        // The frontier is for the build only (burnt absent): the run time reads the name of the filter next to it, in the
        // "Filter" of the same "CrisChannel".
        var frontierPath = Relative( value.Path );
        if( _compiled.Replace( monitor, frontierPath, null )
            && _compiled.Add( monitor, frontierPath[..(frontierPath.LastIndexOf( ':' ) + 1)] + FilterKey, name ) )
        {
            _written[value.Path] = new Written( frontier, name );
        }
    }

    // A command named in the frontier of a remote that the party doesn't accept from it: the remote may send it, the
    // party refuses it. The commands that come through a glob or a name are filtered out silently (see the description).
    void CheckNamedCommands( IActivityMonitor monitor, PartySection p, CrisFrontier frontier, RemoteFrontier remote )
    {
        foreach( var e in frontier.Types )
        {
            if( e.Kind != CrisFrontierEntryKind.Type || FindCrisType( e ) is not CrisType t || !IsCommand( t ) ) continue;
            if( !IsAccepted( t, remote.InsideSystem ?? true, out var reason ) )
            {
                monitor.Warn( $"'{frontier.Path}' names the command '{e.Text}' but '{p.Path}' can't send it: {reason}." );
                remote.Refused.Add( (t.PocoName, reason!) );
            }
        }
    }

    CrisType? FindCrisType( CrisFrontierEntry e )
    {
        var typeName = e.TypeName!.Replace( '+', '.' );
        foreach( var t in _directory.CrisTypes )
        {
            var p = t.CrisPocoType;
            if( p.SecondaryTypes.Select( s => s.Type ).Prepend( p.Type ).Any( i => typeName.Equals( i.FullName?.Replace( '+', '.' ), StringComparison.Ordinal )
                                                                                   && e.AssemblyName!.Equals( i.Assembly.GetName().Name, StringComparison.OrdinalIgnoreCase ) ) )
            {
                return t;
            }
        }
        return null;
    }

    static bool IsCommand( CrisType t ) => t.Kind is CrisPocoKind.Command or CrisPocoKind.CommandWithResult;

    // The rule of the channel (CrisChannelFeature.IsAcceptedFromRemote) without the frontier: a command handled by the App,
    // not private, internal from inside the System only. The routed command has no handler: the channel handles it, from
    // inside the System.
    static bool IsAccepted( CrisType t, bool insideSystem, out string? reason )
    {
        reason = null;
        if( typeof( IPartyRoutedCommand ).IsAssignableFrom( t.CrisPocoType.Type ) )
        {
            if( !insideSystem ) reason = "the routed command comes from inside the System only";
        }
        else if( !IsCommand( t ) ) reason = "it is not a command";
        else if( !t.IsHandled ) reason = "the App doesn't handle it";
        else if( t.Exposure == CrisExposure.Private ) reason = "it is [Private]";
        else if( t.Exposure == CrisExposure.Internal && !insideSystem ) reason = "it is [Internal] and the remote is outside the System";
        return reason == null;
    }

    // Whether each static remote is inside the System of its local party (the same domain and environment).
    static Dictionary<string, bool> GetInsideSystem( AppIdentityResolution c )
    {
        var result = new Dictionary<string, bool>( StringComparer.OrdinalIgnoreCase );
        Add( c.Names, c.Remotes );
        foreach( var t in c.Tenants ) Add( t.Names, t.Remotes );
        return result;

        void Add( PartyNames owner, IEnumerable<ResolvedRemote> remotes )
        {
            foreach( var r in remotes )
            {
                if( r.Template == null ) result[r.Anchor.Path] = r.Names.DomainName == owner.DomainName && r.Names.EnvironmentName == owner.EnvironmentName;
            }
        }
    }

    bool IsInApp( string path ) => path.Length > _appPath.Length + 1
                                   && path[_appPath.Length] == ':'
                                   && path.StartsWith( _appPath, StringComparison.OrdinalIgnoreCase );

    string Relative( string path ) => path[(_appPath.Length + 1)..];

    // The commands that a filter lets in from a remote inside or outside the System.
    IEnumerable<string> GetAccepted( IPocoTypeSet set, bool insideSystem )
    {
        return _directory.CrisTypes.Where( t => set.Contains( t.CrisPocoType ) && IsAccepted( t, insideSystem, out _ ) )
                                   .Select( t => t.PocoName )
                                   .Order( StringComparer.Ordinal );
    }

    /// <summary>
    /// Gets the "CrisChannel" section of the description of the App: the frontiers by name (their filter name, the commands
    /// that they let in from inside and from outside the System), then the remotes (their path, their frontier, whether they are
    /// inside the System, absent for a template; the commands named in their frontier that they can't send).
    /// </summary>
    public JsonObject ToJson()
    {
        var frontiers = new JsonArray();
        foreach( var name in _filters.Keys.Order( StringComparer.Ordinal ) )
        {
            var set = _filters[name];
            frontiers.Add( new JsonObject
            {
                ["Name"] = name,
                ["AcceptedFromInside"] = new JsonArray( GetAccepted( set, true ).Select( n => (JsonNode)n ).ToArray() ),
                ["AcceptedFromOutside"] = new JsonArray( GetAccepted( set, false ).Select( n => (JsonNode)n ).ToArray() )
            } );
        }
        var remotes = new JsonArray();
        foreach( var r in _remotes.Values.OrderBy( r => r.Remote, StringComparer.Ordinal ) )
        {
            var o = new JsonObject { ["Remote"] = r.Remote, ["Frontier"] = r.Frontier };
            if( r.IsTemplate ) o["IsTemplate"] = true;
            if( r.InsideSystem is bool i ) o["InsideSystem"] = i;
            if( r.Refused.Count > 0 )
            {
                o["Refused"] = new JsonArray( r.Refused.Select( x => (JsonNode)new JsonObject { ["Command"] = x.Command, ["Reason"] = x.Reason } ).ToArray() );
            }
            remotes.Add( o );
        }
        return new JsonObject { ["Frontiers"] = frontiers, ["Remotes"] = remotes };
    }

    /// <summary>
    /// Gets the markdown of the "CrisChannel" section: the tables of the frontiers and of the remotes.
    /// </summary>
    public string ToMarkdown()
    {
        var nl = Environment.NewLine;
        var b = new StringBuilder();
        b.Append( "### The frontiers" ).Append( nl ).Append( nl )
         .Append( "| Frontier | Accepted from inside the System | Accepted from outside |" ).Append( nl )
         .Append( "|---|---|---|" ).Append( nl );
        foreach( var name in _filters.Keys.Order( StringComparer.Ordinal ) )
        {
            var set = _filters[name];
            b.Append( "| `" ).Append( name ).Append( "` | " ).Append( Names( GetAccepted( set, true ) ) ).Append( " | " )
             .Append( Names( GetAccepted( set, false ) ) ).Append( " |" ).Append( nl );
        }
        b.Append( nl ).Append( "### The remotes" ).Append( nl ).Append( nl )
         .Append( "| Remote | Frontier | Inside the System | Named but refused |" ).Append( nl )
         .Append( "|---|---|---|---|" ).Append( nl );
        foreach( var r in _remotes.Values.OrderBy( r => r.Remote, StringComparer.Ordinal ) )
        {
            b.Append( "| `" ).Append( r.Remote ).Append( '`' ).Append( r.IsTemplate ? " (template)" : "" ).Append( " | `" ).Append( r.Frontier ).Append( "` | " )
             .Append( r.InsideSystem switch { true => "yes", false => "no", null => "" } ).Append( " | " )
             .Append( string.Join( "<br>", r.Refused.Select( x => $"`{x.Command}`: {x.Reason}" ) ) ).Append( " |" ).Append( nl );
        }
        return b.ToString();

        static string Names( IEnumerable<string> names )
        {
            var all = names.Select( n => $"`{n}`" ).ToList();
            return all.Count == 0 ? "*(none)*" : string.Join( ", ", all );
        }
    }
}

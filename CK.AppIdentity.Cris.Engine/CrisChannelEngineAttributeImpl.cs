using CK.AppIdentity.Cris;
using CK.Core;
using CK.Engine.ReaDI;
using CK.Setup.Cris;
using CK.TypeCache;

namespace CK.Setup;

/// <summary>
/// The engine of the Cris channels (through the <see cref="CrisChannelEngineAttribute"/> of
/// <see cref="CrisChannelFeatureDriver"/>), in every App whose configuration declares a party: the frontiers of the
/// channels (see <see cref="CrisChannelConfiguration.Frontier"/>) are compiled with the types of the App.
/// <list type="bullet">
///   <item>Every frontier written in the configuration of the App (the <c>"CrisChannel:Frontier"</c> of a remote, of a
///   remote template, of a "Defaults" above them) becomes a run time filter of the serialization (see
///   <see cref="PocoSerializationLayer"/>): its type set (<see cref="CrisFrontierCompiler"/>) and the types of the
///   channel's protocol (the envelope, the routed command, the call result and its error). A name is its own filter
///   ("AllExchangeable", "None", "Frontier:{Name}" for a named frontier), an inline frontier is
///   "Frontier:{the path of the section that holds its CrisChannel}" ("Frontier:AppIdentity:Remotes:Worker").</item>
///   <item>The name of the filter is burnt in place of the frontier (<see cref="CompiledConfigurationBuilder.Replace"/>):
///   the run time reads a name, and computes nothing.</item>
///   <item>A remote that has the channel without a frontier is an error.</item>
///   <item>A command named in the frontier of a remote that the party doesn't accept from it is a warning (not handled
///   by the App, private, internal for a remote outside the System).</item>
///   <item>The frontiers, their commands and the frontier of each remote are the <c>"CrisChannel"</c> section of the
///   description of the App (<see cref="AppDescription"/>).</item>
/// </list>
/// </summary>
[ReaDI]
public sealed class CrisChannelEngineAttributeImpl : EngineAttributeImpl<ICachedType, CrisChannelEngineAttribute>
{
    /// <summary>
    /// Compiles the frontiers of the channels of the party of the App (for each instance of a fleet App), burns the names
    /// of their filters and describes them.
    /// </summary>
    /// <param name="monitor">The monitor to use.</param>
    /// <param name="app">The App.</param>
    /// <param name="directory">The Cris types of the App.</param>
    /// <param name="layer">The serialization layer of the App: it receives the filters.</param>
    /// <param name="compiled">The burnt values of the App.</param>
    /// <param name="description">The description of the App.</param>
    /// <param name="check">The check of the party of the App. Null when the App has no party components.</param>
    /// <param name="compiler">The compiler of the frontiers. Null when the named frontiers are invalid (the error is logged).</param>
    [ReaDI]
    public void CompileFrontiers( IActivityMonitor monitor,
                                  AppGenContext app,
                                  ICrisDirectoryServiceEngine directory,
                                  PocoSerializationLayer layer,
                                  CompiledConfigurationBuilder compiled,
                                  AppDescription description,
                                  PartyConfigurationCheck? check = null,
                                  CrisFrontierCompiler? compiler = null )
    {
        if( app.IsUnifiedPure || check == null || compiler == null || app.Configuration == null || check.Parties.Count == 0 ) return;
        using( monitor.OpenInfo( $"Compiling the frontiers of the Cris channels of {app}." ) )
        {
            var c = new FrontierCompilation( app.Configuration.Path, directory, layer, compiled, compiler );
            foreach( var party in check.Parties ) c.Add( monitor, party.Resolution );
            if( c.HasChannels ) description.Add( monitor, "CrisChannel", c.ToJson(), "The Cris channels", c.ToMarkdown() );
        }
    }
}

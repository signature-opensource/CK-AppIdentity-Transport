using CK.Core;
using CK.Cris;

namespace CK.AppIdentity.Cris;

/// <summary>
/// The configuration of the Cris channel of a remote (its <c>"CrisChannel"</c> section), read along its levels: the remote,
/// then the "Defaults" above it.
/// </summary>
[ConfigurationModel]
public sealed class CrisChannelConfiguration : IConfigurationModel
{
    /// <summary>
    /// Gets the frontier of the channel: the commands that the remote can make this party execute, and the types that come
    /// with them. There is no implicit frontier: a remote that has the channel without one is an error (refused at run
    /// time). It is written in the remote's "CrisChannel" or in a "Defaults" above it (the nearest one wins, whole), as a
    /// <see cref="CrisFrontierConfiguration"/>: <c>{ "Types": [...], "ExcludedTypes": [...] }</c>, the union of its "Types"
    /// minus its "ExcludedTypes", each entry:
    /// <list type="bullet">
    ///   <item>an entry without a comma is a name: <c>"AllExchangeable"</c> (every exchangeable type), <c>"None"</c> (no
    ///   command), or a named frontier of the App (the <c>"Frontiers"</c> of the "Cris" singleton, see <see cref="CK.Cris.CrisConfiguration"/>);</item>
    ///   <item>an assembly qualified type name is a Poco type, with its closure (<c>"Acme.ICreateOrderCommand, Acme"</c>);</item>
    ///   <item><c>"*, Assembly"</c> is the public and internal Poco types of an assembly, never the private ones;</item>
    ///   <item>the <c>"ExcludedTypes"</c> win.</item>
    /// </list>
    /// The channel applies its own rule on top of it (see <see cref="CrisChannelFeature.IsAcceptedFromRemote(ICrisPocoModel)"/>):
    /// a command handled here, not private, internal from inside the System only. Its protocol (the envelope, the routed
    /// command, the results) is never written: it is always there.
    /// <para>
    /// This is a Compile value: the build compiles it into a filter of the serialization and writes the name of the filter
    /// next to it (<see cref="Filter"/>), so the run time reads a name. A remote declared at run time (a fleet's instance,
    /// an enlisted party) takes the frontier of its template or of the "Defaults" above it.
    /// </para>
    /// </summary>
    [Compile]
    public CrisFrontierConfiguration? Frontier { get; init; }

    /// <summary>
    /// Gets the name of the serialization filter that the <see cref="Frontier"/> is compiled into: the build writes it next
    /// to the frontier (in the remote's "CrisChannel" or in the "Defaults" that has it), never the configuration.
    /// <para>
    /// Why: the run time doesn't compute a frontier. The channel reads this name to find the filter in the generated code,
    /// and what the remote sends is read with it.
    /// </para>
    /// <para>
    /// The names:
    /// <list type="bullet">
    ///   <item><term>"AllExchangeable"</term><description>every exchangeable type;</description></item>
    ///   <item><term>"None"</term><description>no command;</description></item>
    ///   <item><term>"Frontier:{Name}"</term><description>a named frontier of the App;</description></item>
    ///   <item><term>"Frontier:{Path}"</term><description>a frontier written inline, at this path.</description></item>
    /// </list>
    /// </para>
    /// </summary>
    [Compile]
    [ConfigurationBuildOutput]
    public string? Filter { get; init; }
}

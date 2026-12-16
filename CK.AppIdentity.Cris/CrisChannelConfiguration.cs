using CK.Core;

namespace CK.AppIdentity.Cris;

/// <summary>
/// The configuration of the Cris channel of a remote (its <c>"CrisChannel"</c> section), read along its levels: the remote,
/// then the "Defaults" above it.
/// </summary>
public sealed class CrisChannelConfiguration : IConfigurationModel
{
    /// <summary>
    /// Gets the frontier of the channel: the commands that the remote can make this party execute, and the types that come
    /// with them. There is no implicit frontier: a remote that has the channel without one is an error (refused at run
    /// time). It is written in the remote's "CrisChannel" or in a "Defaults" above it, as
    /// <c>string|string[]|{ "Types": [...], "ExcludedTypes": [...] }</c>:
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
    /// This is a Compile value: the build compiles it into a filter of the serialization and burns the name of the filter in
    /// its place, so the run time reads a name. A remote declared at run time (a fleet's instance, an enlisted party) takes
    /// the frontier of its template or of the "Defaults" above it.
    /// </para>
    /// </summary>
    [Compile]
    public ImmutableConfigurationSection? Frontier { get; init; }
}

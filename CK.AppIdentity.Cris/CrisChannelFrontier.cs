using CK.Core;
using CK.Cris;
using CK.Poco.Exc.Json;
using System.Collections.Generic;
using System.Linq;

namespace CK.AppIdentity.Cris;

/// <summary>
/// A frontier of the channels: a run time filter compiled by the build (see <see cref="CrisChannelConfiguration.Frontier"/>)
/// and the commands that it lets in. Computed once per filter by the <see cref="CrisChannelModels"/>, shared by the
/// channels that have it.
/// </summary>
sealed class CrisChannelFrontier
{
    readonly CrisChannelModels _models;
    readonly HashSet<string> _members;

    internal CrisChannelFrontier( CrisChannelModels models, ExchangeableRuntimeFilter filter )
    {
        _models = models;
        Filter = filter;
        // What a remote sends is read with the frontier: a type outside it can't be read (the protocol's types are in).
        ImportOptions = new PocoJsonImportOptions( PocoJsonImportOptions.ToStringDefault ) { TypeFilterName = filter.Name };
        var all = models.Directory.CrisPocoModels;
        _members = all.Where( m => filter.Contains( m.CommandType ) ).Select( m => m.PocoName ).ToHashSet();
        AcceptedFromInside = all.Where( m => IsAcceptedFromRemote( m, insideSystem: true ) ).Select( m => m.PocoName ).ToArray();
        AcceptedFromOutside = all.Where( m => IsAcceptedFromRemote( m, insideSystem: false ) ).Select( m => m.PocoName ).ToArray();
    }

    /// <summary>
    /// Gets the run time filter.
    /// </summary>
    public ExchangeableRuntimeFilter Filter { get; }

    /// <summary>
    /// Gets the name of the filter.
    /// </summary>
    public string Name => Filter.Name;

    /// <summary>
    /// Gets the options that read what a remote sends (the commands and their envelope).
    /// </summary>
    public PocoJsonImportOptions ImportOptions { get; }

    /// <summary>
    /// Gets the names of the commands accepted from a remote inside the System.
    /// </summary>
    public IReadOnlyList<string> AcceptedFromInside { get; }

    /// <summary>
    /// Gets the names of the commands accepted from a remote outside the System.
    /// </summary>
    public IReadOnlyList<string> AcceptedFromOutside { get; }

    /// <summary>
    /// Gets whether a command or an event is in the frontier.
    /// </summary>
    /// <param name="model">The model.</param>
    /// <returns>True when the frontier has it.</returns>
    public bool Contains( ICrisPocoModel model ) => _members.Contains( model.PocoName );

    /// <summary>
    /// Gets whether a command can be received from a remote that has this frontier: it is in the frontier and the rule of
    /// the channel accepts it (see <see cref="CrisChannelFeature.IsAcceptedFromRemote(ICrisPocoModel)"/>).
    /// </summary>
    /// <param name="model">The command model.</param>
    /// <param name="insideSystem">Whether the remote is inside the System.</param>
    /// <returns>True if the remote may send it.</returns>
    public bool IsAcceptedFromRemote( ICrisPocoModel model, bool insideSystem ) => Contains( model ) && _models.IsAcceptedFromRemote( model, insideSystem );
}

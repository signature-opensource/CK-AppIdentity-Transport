using CK.AppIdentity.TransportLayer;
using CK.Core;
using CK.Cris;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Threading.Channels;
using System.Threading.Tasks;

namespace CK.AppIdentity.Cris;

/// <summary>
/// Sends Cris commands to the <see cref="ChannelFeature.Party"/> and executes the commands it sends.
/// <para>
/// A command received from the remote is executed with the default (anonymous) ambient services: the
/// only identity that is established is the one of the remote party itself, that is available as a
/// scoped <see cref="IRemoteParty"/> service. Nothing in the message can claim a user identity.
/// </para>
/// <para>
/// A remote may only send the commands this party accepts from it (see <see cref="IsAcceptedFromRemote(ICrisPocoModel)"/>):
/// on each connection, each side advertises them to the other (see <see cref="AcceptedCommands"/>). The other ones are
/// refused before any validation. What the remote sends is read with its frontier (see <see cref="FrontierName"/>): a
/// type outside it can't be read.
/// </para>
/// </summary>
public sealed partial class CrisChannelFeature : ChannelFeature
{
    readonly PocoDirectory _pocoDirectory;
    readonly IPocoFactory<ICrisResultError> _errorFactory;
    readonly IPocoFactory<ICrisCallResult> _callResultFactory;
    readonly IncomingCommandExecutor _executor;
    readonly CrisChannelModels _models;
    readonly CrisChannelFrontier _frontier;
    readonly ICrisChannelReceptionHandler? _receptionHandler;
    readonly IEnumerable<ICrisIncomingCommandTransformer> _incomingTransformers;
    readonly IEnumerable<ICrisForwardedEnvelopeFilter> _forwardedEnvelopeFilters;
    readonly ICrisRoutedCommandSeal? _routedCommandSeal;
    // The envelopes of the commands not yet sent.
    readonly ConcurrentDictionary<ActivityMonitor.LogKey, ICrisCallEnvelope> _envelopes;
    // The command names the remote accepts from us: null until its first advertisement.
    volatile IReadOnlySet<string>? _acceptedCommands;
    readonly TaskCompletionSource _firstAccepted;
    // The final caller-only events received for a command not yet executed.
    readonly ConcurrentDictionary<ActivityMonitor.LogKey, List<IEvent>> _finalEvents;
    // The commands sent and not yet executed (this includes the ones still in _toSend).
    // A command is completed exactly once: by the one that removes it from here.
    readonly ConcurrentDictionary<ActivityMonitor.LogKey, ExecutingCommand> _executing;
    // Commands to send in order. The send loop waits for the first handler to exist.
    readonly Channel<ExecutingCommand> _toSend;
    // Resolved with the first handler (or null on teardown).
    readonly TaskCompletionSource<Protocol?> _firstHandler;
    // The latest handler. Once a handler exists, its messages are queued by the transport controller
    // that outlives the connections: a message enqueued while disconnected is sent on reconnection.
    volatile Protocol? _handler;

    internal CrisChannelFeature( TransportFeature transportFeature,
                                 PocoDirectory pocoDirectory,
                                 IPocoFactory<ICrisResultError> errorFactory,
                                 IPocoFactory<ICrisCallResult> callResultFactory,
                                 CrisExecutionHost executionHost,
                                 IDIContainer<AppIdentityDIContainerDefinition.Data> endpoint,
                                 CrisChannelModels models,
                                 CrisChannelFrontier frontier,
                                 ICrisChannelReceptionHandler? receptionHandler,
                                 IEnumerable<ICrisIncomingCommandTransformer> incomingTransformers,
                                 IEnumerable<ICrisForwardedEnvelopeFilter> forwardedEnvelopeFilters,
                                 ICrisRoutedCommandSeal? routedCommandSeal )
        : base( transportFeature )
    {
        _incomingTransformers = incomingTransformers;
        _forwardedEnvelopeFilters = forwardedEnvelopeFilters;
        _routedCommandSeal = routedCommandSeal;
        _pocoDirectory = pocoDirectory;
        _models = models;
        _frontier = frontier;
        _receptionHandler = receptionHandler;
        _envelopes = new ConcurrentDictionary<ActivityMonitor.LogKey, ICrisCallEnvelope>();
        _firstAccepted = new TaskCompletionSource( TaskCreationOptions.RunContinuationsAsynchronously );
        _finalEvents = new ConcurrentDictionary<ActivityMonitor.LogKey, List<IEvent>>();
        _errorFactory = errorFactory;
        _callResultFactory = callResultFactory;
        _executor = new IncomingCommandExecutor( this, executionHost, endpoint );
        _executing = new ConcurrentDictionary<ActivityMonitor.LogKey, ExecutingCommand>();
        _toSend = Channel.CreateUnbounded<ExecutingCommand>( new UnboundedChannelOptions { SingleReader = true } );
        _firstHandler = new TaskCompletionSource<Protocol?>( TaskCreationOptions.RunContinuationsAsynchronously );
        Party.Owner.DescriptionChanged.Sync += OnLocalDescriptionChanged;
        _ = Task.Run( SendLoopAsync );
    }

    protected override PeerProtocolHandler CreateHandler( IActivityMonitor monitor, ref PeerProtocolHandler.CreateParameters c )
    {
        Throw.DebugAssert( c.Protocol.Version == 0 );
        return new Protocol( this, ref c );
    }

    protected override void OnCurrentHandlerChanged( IActivityMonitor monitor, PeerProtocolHandler? previous, PeerProtocolHandler? current )
    {
        if( current != null )
        {
            var h = (Protocol)current;
            _handler = h;
            _firstHandler.TrySetResult( h );
            // On each connection, we tell the remote what it may send us, and what we are.
            SendAccepted( monitor, h );
        }
    }

    void SendAccepted( IActivityMonitor monitor, Protocol h )
    {
        // A connection and a change of our description (an HTTP endpoint that starts) announce it from different threads:
        // reading the description and enqueuing it is atomic, so the last announcement received is the latest description
        // (otherwise a description read before the change could be enqueued after it, and replace it on the remote).
        lock( _announceLock )
        {
            h.SendAccepted( monitor, IsRemoteInsideSystem ? _frontier.AcceptedFromInside : _frontier.AcceptedFromOutside, Party.Owner.Description );
        }
    }

    readonly object _announceLock = new object();

    // Our description changed (the HTTP endpoints know their URL once the host has started): it is announced again.
    void OnLocalDescriptionChanged( IActivityMonitor monitor, ILocalParty local )
    {
        if( _handler is { } h ) SendAccepted( monitor, h );
    }

    /// <summary>
    /// Gets whether the remote <see cref="ChannelFeature.Party"/> is inside the System of its owner (our local party):
    /// it shares its <see cref="IParty.DomainName"/> and <see cref="IParty.EnvironmentName"/>.
    /// </summary>
    public bool IsRemoteInsideSystem => Party.DomainName == Party.Owner.DomainName
                                        && Party.EnvironmentName == Party.Owner.EnvironmentName;

    /// <summary>
    /// Gets the name of the frontier of the remote: the run time filter that the build compiled from its
    /// <see cref="CrisChannelConfiguration.Frontier"/>. What the remote sends is read with it.
    /// </summary>
    public string FrontierName => _frontier.Name;

    /// <summary>
    /// Gets whether a command can be received from the remote: it is in its frontier (see <see cref="FrontierName"/>), it is
    /// a command handled here, not <see cref="CrisExposure.Private"/> and, when it is <see cref="CrisExposure.Internal"/>, the
    /// remote is inside the System (see <see cref="IsRemoteInsideSystem"/>). Endpoint-only commands are accepted (they are
    /// sent explicitly, never dispatched). The <see cref="IPartyRoutedCommand"/> is accepted from inside the System: the
    /// channel handles it (the protocol is in every frontier).
    /// </summary>
    /// <param name="model">The command model.</param>
    /// <returns>True if the remote may send it.</returns>
    public bool IsAcceptedFromRemote( ICrisPocoModel model ) => _frontier.IsAcceptedFromRemote( model, IsRemoteInsideSystem );

    /// <summary>
    /// Gets the names of the commands that the remote accepts from us (its advertisement, received on each connection),
    /// or null until the first one is received.
    /// <para>
    /// An <see cref="CrisExposure.Internal"/> command never leaves the System: the ones advertised by a remote outside the
    /// System are ignored (a <see cref="ActivityMonitor.Tags.SecurityCritical"/> warning). Such a remote never receives
    /// them, nor captures their dispatch.
    /// </para>
    /// </summary>
    public IReadOnlySet<string>? AcceptedCommands => _acceptedCommands;

    /// <summary>
    /// Waits for the first advertisement of the remote (see <see cref="AcceptedCommands"/>).
    /// </summary>
    /// <param name="timeout">The maximal time to wait.</param>
    /// <returns>True if the remote has advertised its accepted commands, false on timeout.</returns>
    public async Task<bool> WaitForAcceptedCommandsAsync( TimeSpan timeout )
    {
        if( _acceptedCommands != null ) return true;
        try
        {
            await _firstAccepted.Task.WaitAsync( timeout ).ConfigureAwait( false );
            return _acceptedCommands != null;
        }
        catch( TimeoutException )
        {
            return false;
        }
    }

    internal void OnAccepted( IActivityMonitor monitor, HashSet<string> names, PartyDescription? description )
    {
        if( description != null ) Party.SetDescription( monitor, description );
        if( !IsRemoteInsideSystem && names.RemoveWhere( _models.IsInternal ) > 0 )
        {
            monitor.Warn( ActivityMonitor.Tags.SecurityCritical, $"'{Party.FullName}' is outside the System of '{Party.Owner.FullName}' and advertises [Internal] commands: they are ignored." );
        }
        _acceptedCommands = names;
        _firstAccepted.TrySetResult();
        monitor.Info( $"'{Party.FullName}' accepts {names.Count} commands from '{Party.Owner.FullName}'." );
        // Singleton commands: one eventual handler in the tenant (the local party), a local handler always wins.
        // Only the dispatched commands matter (the rule of the executor): a party command is routed by its target, and an
        // endpoint-only command (a login command, handled by the endpoint that receives it) is never dispatched.
        foreach( var other in Party.Owner.Remotes )
        {
            if( other == Party || other.GetFeature<CrisChannelFeature>()?.AcceptedCommands is not { } o ) continue;
            foreach( var name in names )
            {
                if( o.Contains( name ) && _models.IsDispatched( name ) )
                {
                    monitor.Error( $"Deployment error: command '{name}' is handled by '{Party.FullName}' and '{other.FullName}' for '{Party.Owner.FullName}'. It cannot be dispatched." );
                }
            }
        }
    }

    internal void OnFinalEvent( IActivityMonitor monitor, ActivityMonitor.LogKey key, IEvent e )
    {
        if( e.CrisPocoModel.Kind != CrisPocoKind.CallerOnlyEvent )
        {
            RefuseEvent( monitor, key, e );
            return;
        }
        if( !_executing.ContainsKey( key ) )
        {
            monitor.Warn( $"Received final event '{e.CrisPocoModel.PocoName}' from '{Party.FullName}' for unknown command '{key}'. Ignored." );
            return;
        }
        var events = _finalEvents.GetOrAdd( key, _ => new List<IEvent>() );
        lock( events ) events.Add( e );
    }

    /// <summary>
    /// Gets the poco directory (to create the commands to send).
    /// </summary>
    public PocoDirectory PocoDirectory => _pocoDirectory;

    /// <summary>
    /// Sends a command to the remote party.
    /// <para>
    /// This never throws: the returned <see cref="IExecutingCommand{T}.ExecutedCommand"/> eventually carries
    /// the remote result or a <see cref="ICrisResultError"/> if the command cannot be sent or its result cannot be read.
    /// The command is sent as soon as a connection to the remote is established.
    /// </para>
    /// <para>
    /// With a <paramref name="timeout"/>, a command that is not executed in time completes with a "Cris.Timeout" error: it
    /// is abandoned (a command not sent yet is never sent, a late answer is ignored). Without it, the command waits for its
    /// answer (or for the destruction of the remote): never wait for it with a <c>WaitAsync</c>, the command would stay
    /// pending.
    /// </para>
    /// <para>
    /// Only the caller-only events cross the channel (they travel with the response): the immediate ones appear in
    /// <see cref="IExecutingCommand.ImmediateEvents"/>, the final ones in <see cref="IExecutedCommand.Events"/>. The routed
    /// events are dispatched in the remote party, where the command executed.
    /// </para>
    /// </summary>
    /// <typeparam name="T">The command type.</typeparam>
    /// <param name="monitor">The monitor to use.</param>
    /// <param name="command">The command to send.</param>
    /// <param name="issuerToken">Optional issuer token. When null a new token is obtained from the <paramref name="monitor"/>.</param>
    /// <param name="envelope">Optional envelope in which the command is sent (see <see cref="ICrisCallEnvelope"/>): its <see cref="ICrisCallEnvelope.Command"/> is set when it is sent. By default, an empty one.</param>
    /// <param name="timeout">Optional maximal time to wait for the answer. Must be positive.</param>
    /// <returns>The executing command.</returns>
    public IExecutingCommand<T> SendCommand<T>( IActivityMonitor monitor,
                                                T command,
                                                ActivityMonitor.Token? issuerToken = null,
                                                ICrisCallEnvelope? envelope = null,
                                                TimeSpan? timeout = null )
        where T : class, IAbstractCommand
    {
        Throw.CheckNotNullArgument( monitor );
        Throw.CheckNotNullArgument( command );
        Throw.CheckArgument( timeout == null || timeout.Value > TimeSpan.Zero );
        issuerToken ??= monitor.CreateToken( $"Sending '{command.CrisPocoModel.PocoName}' command to '{Party.FullName}'." );
        var executing = new ExecutingCommand<T>( command, issuerToken );
        if( !_executing.TryAdd( issuerToken.Key, executing ) )
        {
            Throw.ArgumentException( nameof( issuerToken ), $"Issuer token '{issuerToken.Key}' is already used by a command being sent to '{Party.FullName}'." );
        }
        if( envelope != null ) _envelopes[issuerToken.Key] = envelope;
        if( !_toSend.Writer.TryWrite( executing ) )
        {
            monitor.Warn( $"Channel to '{Party.FullName}' is closed. Command '{command.CrisPocoModel.PocoName}' cannot be sent." );
            SetError( issuerToken.Key, $"Remote '{Party.FullName}' is no more available." );
        }
        else if( _handler == null )
        {
            monitor.Info( $"No connection to '{Party.FullName}' yet. Command '{command.CrisPocoModel.PocoName}' will be sent once connected." );
        }
        if( timeout != null && !executing.ExecutedCommand.IsCompleted )
        {
            _ = AbandonOnTimeoutAsync( issuerToken.Key, command.CrisPocoModel.PocoName, executing.ExecutedCommand, timeout.Value );
        }
        return executing;
    }

    // Runs in the background: the caller's monitor is not used.
    async Task AbandonOnTimeoutAsync( ActivityMonitor.LogKey key, string commandName, Task executed, TimeSpan timeout )
    {
        try
        {
            await executed.WaitAsync( timeout ).ConfigureAwait( false );
        }
        catch( TimeoutException )
        {
            var text = $"Party '{Party.FullName}' did not answer '{commandName}' within {timeout}.";
            if( Complete( key, CreateError( text, "Cris.Timeout" ), ImmutableArray<UserMessage>.Empty ) )
            {
                ActivityMonitor.StaticLogger.Warn( text );
            }
        }
    }

    async Task SendLoopAsync()
    {
        var h = await _firstHandler.Task.ConfigureAwait( false );
        await foreach( var c in _toSend.Reader.ReadAllAsync().ConfigureAwait( false ) )
        {
            if( h == null )
            {
                SetError( c.IssuerToken.Key, $"Remote '{Party.FullName}' is no more available." );
                continue;
            }
            // A command abandoned before it is sent (see SendCommand's timeout) is never sent.
            if( !_executing.ContainsKey( c.IssuerToken.Key ) ) continue;
            // A reconnection may have created a new handler.
            h = _handler ?? h;
            IOutgoingMessage message;
            try
            {
                _envelopes.TryRemove( c.IssuerToken.Key, out var envelope );
                message = h.CreateCommandMessage( c, c.Command, envelope );
            }
            catch( System.Exception ex )
            {
                ActivityMonitor.StaticLogger.Error( $"Unable to serialize command '{c.Command.CrisPocoModel.PocoName}' for '{Party.FullName}'.", ex );
                SetError( c.IssuerToken.Key, "Unable to serialize the command." );
                continue;
            }
            if( !await h.TryEnqueueAsync( message ).ConfigureAwait( false ) )
            {
                message.Dispose();
                SetError( c.IssuerToken.Key, $"Remote '{Party.FullName}' is no more available." );
            }
        }
    }

    internal Task OnImmediateEventAsync( IActivityMonitor monitor, ActivityMonitor.LogKey key, IEvent e )
    {
        if( e.CrisPocoModel.Kind != CrisPocoKind.CallerOnlyImmediateEvent )
        {
            RefuseEvent( monitor, key, e );
            return Task.CompletedTask;
        }
        if( _executing.TryGetValue( key, out var c ) )
        {
            return c.DarkSide.AddImmediateEventAsync( monitor, e );
        }
        monitor.Warn( $"Received immediate event '{e.CrisPocoModel.PocoName}' from '{Party.FullName}' for unknown command '{key}'. Ignored." );
        return Task.CompletedTask;
    }

    // Only the caller-only events cross the channel: another event (a local one would be dispatched to the local handlers,
    // in the caller's identity) is refused, and its command fails: the remote doesn't follow the protocol.
    void RefuseEvent( IActivityMonitor monitor, ActivityMonitor.LogKey key, IEvent e )
    {
        monitor.Warn( ActivityMonitor.Tags.SecurityCritical, $"Received event '{e.CrisPocoModel.PocoName}' ({e.CrisPocoModel.Kind}) from '{Party.FullName}' for command '{key}': only the caller-only events cross the channel. Refused." );
        SetError( key, $"Remote '{Party.FullName}' sent an event that is not caller-only." );
    }

    internal void OnExecuted( IActivityMonitor monitor, ActivityMonitor.LogKey key, ICrisCallResult? result )
    {
        bool known = result != null
                        ? Complete( key, result.Result, result.ValidationMessages?.ToImmutableArray() ?? ImmutableArray<UserMessage>.Empty )
                        : SetError( key, "Unable to read the command result." );
        if( !known )
        {
            monitor.Warn( $"Received a result from '{Party.FullName}' for unknown command '{key}'. Ignored." );
        }
    }

    bool SetError( ActivityMonitor.LogKey key, string message ) => Complete( key, CreateError( message ), ImmutableArray<UserMessage>.Empty );

    internal ICrisResultError CreateError( string message, string? resName = null )
    {
        return _errorFactory.Create( e => e.Errors.Add( resName == null
                                                            ? new UserMessage( UserMessageLevel.Error,
                                                                               MCString.CreateNonTranslatable( NormalizedCultureInfo.CodeDefault, message ) )
                                                            : UserMessage.Error( NormalizedCultureInfo.CodeDefault, message, resName ) ) );
    }

    bool Complete( ActivityMonitor.LogKey key, object? result, ImmutableArray<UserMessage> validationMessages )
    {
        if( _executing.TryRemove( key, out var c ) )
        {
            _envelopes.TryRemove( key, out _ );
            var command = c.Command;
            var events = _finalEvents.TryRemove( key, out var finals ) ? finals.ToImmutableArray() : ImmutableArray<IEvent>.Empty;
            c.DarkSide.SetResult( command.CrisPocoModel.CreateExecutedCommand( command, result, validationMessages, events, c ) );
            return true;
        }
        return false;
    }

    protected override void Teardown( FeatureLifetimeContext context )
    {
        Party.Owner.DescriptionChanged.Sync -= OnLocalDescriptionChanged;
        _toSend.Writer.TryComplete();
        _firstHandler.TrySetResult( null );
        _firstAccepted.TrySetResult();
        foreach( var key in _executing.Keys )
        {
            SetError( key, $"Remote '{Party.FullName}' is no more available." );
        }
    }
}

using CK.AppIdentity.TransportLayer;
using CK.Core;
using CK.Cris;
using CK.Poco.Exc.Json;
using System;
using System.Buffers;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Threading.Tasks;

namespace CK.AppIdentity.Cris;

public sealed partial class CrisChannelFeature
{
    // Caller to callee: the issuer token, then the typed ICrisCallEnvelope that contains the command.
    const byte DCommand = 1;
    // Callee to caller: the issuer token key and a typed immediate event.
    const byte DImmediateEvent = 2;
    // Callee to caller: the issuer token key and the untyped ICrisCallResult.
    const byte DExecuted = 3;
    // Callee to caller: the issuer token key and a typed final caller-only event (sent before its DExecuted).
    const byte DFinalEvent = 4;
    // Both ways, on each connection (and again when the sender's description changes): the names of the commands the
    // sender accepts from the receiver, then the sender's description (its public URL and its client applications).
    const byte DAccepted = 5;

    /// <summary>
    /// Implements the Cris protocol. A message starts with one of the D* discriminators.
    /// <para>
    /// The answers (immediate events and final result) are sent on the high priority queue: they are
    /// small, never block the runner that executes the command and keep their relative order.
    /// </para>
    /// </summary>
    internal sealed class Protocol : PeerProtocolHandler
    {
        readonly CrisChannelFeature _feature;

        static readonly PocoJsonExportOptions _exportOptions = new( PocoJsonExportOptions.ToStringDefault ) { TypeFilterName = "AllExchangeable" };
        static readonly PocoJsonImportOptions _importOptions = new( PocoJsonImportOptions.ToStringDefault ) { TypeFilterName = "AllExchangeable" };

        // The exchange options, also used for the command of a routed command.
        internal static PocoJsonExportOptions ExchangeExportOptions => _exportOptions;
        internal static PocoJsonImportOptions ExchangeImportOptions => _importOptions;

        public Protocol( CrisChannelFeature feature, ref CreateParameters createParameters )
            : base( ref createParameters )
        {
            _feature = feature;
        }

        internal IOutgoingMessage CreateCommandMessage( ExecutingCommand c, IAbstractCommand command, ICrisCallEnvelope? envelope )
        {
            envelope ??= _feature._pocoDirectory.Create<ICrisCallEnvelope>();
            envelope.Command = command;
            return MessageFactory.Create( bytes =>
            {
                var w = new FastByteWriter( bytes );
                w.WriteByte( DCommand );
                w.WriteString( c.IssuerToken.ToString() );
                w.Commit();
                _feature._pocoDirectory.WriteJson( bytes, envelope, withType: true, _exportOptions );
            }, source: c );
        }

        internal void SendImmediateEvent( IActivityMonitor monitor, ActivityMonitor.LogKey key, IEvent e ) => SendEvent( monitor, DImmediateEvent, key, e );

        internal void SendFinalEvent( IActivityMonitor monitor, ActivityMonitor.LogKey key, IEvent e ) => SendEvent( monitor, DFinalEvent, key, e );

        internal void SendAccepted( IActivityMonitor monitor, IReadOnlyList<string> names, PartyDescription description )
        {
            Enqueue( monitor, MessageFactory.Create( bytes =>
            {
                var w = new FastByteWriter( bytes );
                w.WriteByte( DAccepted );
                w.WriteInt32( names.Count );
                foreach( var n in names ) w.WriteString( n );
                // The description follows the names, in length-prefixed blocks (see PartyDescriptionCodec).
                PartyDescriptionCodec.Write( ref w, description );
                w.Commit();
            } ) );
        }

        void SendEvent( IActivityMonitor monitor, byte discriminator, ActivityMonitor.LogKey key, IEvent e )
        {
            IOutgoingMessage message;
            try
            {
                message = MessageFactory.Create( bytes =>
                {
                    var w = new FastByteWriter( bytes );
                    w.WriteByte( discriminator );
                    w.WriteLogKey( key );
                    w.Commit();
                    _feature._pocoDirectory.WriteJson( bytes, e, withType: true, _exportOptions );
                } );
            }
            catch( Exception ex )
            {
                monitor.Error( $"Unable to serialize immediate event '{e.CrisPocoModel.PocoName}' for '{_feature.Party.FullName}'. It is not sent.", ex );
                return;
            }
            Enqueue( monitor, message );
        }

        internal void SendExecuted( IActivityMonitor monitor, ActivityMonitor.LogKey key, object? result, ImmutableArray<UserMessage> validationMessages )
        {
            var callResult = _feature._callResultFactory.Create( r =>
            {
                r.Result = result;
                if( !validationMessages.IsDefaultOrEmpty ) r.ValidationMessages = [.. validationMessages];
            } );
            IOutgoingMessage message;
            try
            {
                message = CreateExecutedMessage( key, callResult );
            }
            catch( Exception ex )
            {
                monitor.Error( $"Unable to serialize the result for '{_feature.Party.FullName}'. Sending an error instead.", ex );
                message = CreateExecutedMessage( key, CreateError( "Unable to serialize the command result." ) );
            }
            Enqueue( monitor, message );
        }

        internal void SendError( IActivityMonitor monitor, ActivityMonitor.LogKey key, string error )
        {
            Enqueue( monitor, CreateExecutedMessage( key, CreateError( error ) ) );
        }

        ICrisCallResult CreateError( string message )
        {
            return _feature._callResultFactory.Create( r => r.Result = _feature._errorFactory.Create( e => e.Errors.Add(
                new UserMessage( UserMessageLevel.Error, MCString.CreateNonTranslatable( NormalizedCultureInfo.CodeDefault, message ) ) ) ) );
        }

        IOutgoingMessage CreateExecutedMessage( ActivityMonitor.LogKey key, ICrisCallResult callResult )
        {
            return MessageFactory.Create( bytes =>
            {
                var w = new FastByteWriter( bytes );
                w.WriteByte( DExecuted );
                w.WriteLogKey( key );
                w.Commit();
                _feature._pocoDirectory.WriteJson( bytes, callResult, withType: false, _exportOptions );
            } );
        }

        void Enqueue( IActivityMonitor monitor, IOutgoingMessage message )
        {
            if( !TryEnqueueHighPriority( message ) )
            {
                message.Dispose();
                monitor.Warn( $"Remote '{_feature.Party.FullName}' is no more available. Answer is lost." );
            }
        }

        protected override ValueTask ReceiveAsync( IActivityMonitor monitor, IncomingMessage message )
        {
            // Everything is read before the message is released: only the
            // dispatch of an immediate event may complete asynchronously.
            try
            {
                return Handle( monitor, message.Message );
            }
            finally
            {
                message.Dispose();
            }
        }

        ValueTask Handle( IActivityMonitor monitor, ReadOnlySequence<byte> message )
        {
            var r = new FastByteReader( message );
            switch( r.ReadByte() )
            {
                case DCommand:
                    HandleCommand( monitor, ref r );
                    return default;
                case DImmediateEvent:
                    return HandleImmediateEvent( monitor, ref r );
                case DFinalEvent:
                    HandleFinalEvent( monitor, ref r );
                    return default;
                case DAccepted:
                    HandleAccepted( monitor, ref r );
                    return default;
                case DExecuted:
                    HandleExecuted( monitor, ref r );
                    return default;
                default:
                    monitor.Error( $"Invalid Cris message received from '{_feature.Party.FullName}'. Ignored." );
                    return default;
            }
        }

        void HandleCommand( IActivityMonitor monitor, ref FastByteReader r )
        {
            if( !ActivityMonitor.Token.TryParse( r.ReadString(), out var token ) )
            {
                // Without the token, there is no key to answer to.
                monitor.Error( $"Invalid issuer token in a command received from '{_feature.Party.FullName}'. Ignored." );
                return;
            }
            IAbstractCommand? command = null;
            ICrisCallEnvelope? envelope = null;
            try
            {
                // The envelope and its command are read with the frontier of the remote.
                envelope = _feature._pocoDirectory.ReadJson( r.GetAfterHead(), _feature._frontier.ImportOptions ) as ICrisCallEnvelope;
                command = envelope?.Command;
                if( command == null )
                {
                    monitor.Error( $"Received a Poco that is not a command from '{_feature.Party.FullName}'." );
                }
            }
            catch( Exception ex )
            {
                monitor.Error( $"Unable to read a command received from '{_feature.Party.FullName}'.", ex );
            }
            if( command == null )
            {
                SendError( monitor, token.Key, "Unable to read the command." );
                return;
            }
            // Refused before any validation: a command the remote may not send, a party command for another party.
            if( !_feature.IsAcceptedFromRemote( command.CrisPocoModel ) )
            {
                monitor.Warn( ActivityMonitor.Tags.SecurityCritical, $"Command '{command.CrisPocoModel.PocoName}' received from '{_feature.Party.FullName}' is not accepted from it. Refused." );
                SendError( monitor, token.Key, $"Command '{command.CrisPocoModel.PocoName}' is not accepted." );
                return;
            }
            if( command is ICommandTargetParty p && !(_feature.Party.Owner.FullName == p.TargetPartyFullName) )
            {
                monitor.Warn( ActivityMonitor.Tags.SecurityCritical, $"Party command '{command.CrisPocoModel.PocoName}' received from '{_feature.Party.FullName}' targets '{p.TargetPartyFullName}', not '{_feature.Party.Owner.FullName}'. Refused." );
                SendError( monitor, token.Key, $"Party command '{command.CrisPocoModel.PocoName}' doesn't target this party." );
                return;
            }
            Throw.DebugAssert( envelope != null );
            if( command is IPartyRoutedCommand routed )
            {
                // Forwarded to its next hop, or received here (its command is unsealed, checked and executed): on its own task.
                _feature.HandleRouted( monitor, this, token, routed, envelope );
                return;
            }
            if( _feature.TransformIncoming( monitor, this, token, command ) )
            {
                _feature._executor.Execute( this, command, token, envelope );
            }
        }

        void HandleFinalEvent( IActivityMonitor monitor, ref FastByteReader r )
        {
            var key = r.ReadLogKey();
            IEvent? e = null;
            try
            {
                e = _feature._pocoDirectory.ReadJson( r.GetAfterHead(), _importOptions ) as IEvent;
            }
            catch( Exception ex )
            {
                monitor.Error( $"Unable to read a final event received from '{_feature.Party.FullName}'. Ignored.", ex );
                return;
            }
            if( e == null )
            {
                monitor.Error( $"Received a Poco that is not an event from '{_feature.Party.FullName}'. Ignored." );
                return;
            }
            _feature.OnFinalEvent( monitor, key, e );
        }

        void HandleAccepted( IActivityMonitor monitor, ref FastByteReader r )
        {
            var names = ReadAccepted( ref r, out var description, out var error );
            if( names == null )
            {
                monitor.Error( $"Invalid advertisement received from '{_feature.Party.FullName}'. Ignored." );
                return;
            }
            if( error != null )
            {
                monitor.Error( $"Invalid description announced by '{_feature.Party.FullName}' (ignored): {error}" );
            }
            _feature.OnAccepted( monitor, names, description );
        }

        // Reads the content of a DAccepted message: null when the names can't be read (a negative count, or more names
        // announced than the message holds). The count comes from the remote: nothing is allocated from it (each name is
        // read from the bytes that remain). An invalid description is null, with its error.
        internal static HashSet<string>? ReadAccepted( ref FastByteReader r, out PartyDescription? description, out string? error )
        {
            description = null;
            error = null;
            int count = r.ReadInt32();
            if( count < 0 ) return null;
            var names = new HashSet<string>();
            try
            {
                for( int i = 0; i < count; ++i ) names.Add( r.ReadString() );
            }
            catch( System.IO.InvalidDataException )
            {
                return null;
            }
            description = PartyDescriptionCodec.Read( ref r, out error );
            return names;
        }

        ValueTask HandleImmediateEvent( IActivityMonitor monitor, ref FastByteReader r )
        {
            var key = r.ReadLogKey();
            IEvent? e = null;
            try
            {
                e = _feature._pocoDirectory.ReadJson( r.GetAfterHead(), _importOptions ) as IEvent;
            }
            catch( Exception ex )
            {
                monitor.Error( $"Unable to read an immediate event received from '{_feature.Party.FullName}'. Ignored.", ex );
                return default;
            }
            if( e == null )
            {
                monitor.Error( $"Received a Poco that is not an event from '{_feature.Party.FullName}'. Ignored." );
                return default;
            }
            return new ValueTask( _feature.OnImmediateEventAsync( monitor, key, e ) );
        }

        void HandleExecuted( IActivityMonitor monitor, ref FastByteReader r )
        {
            var key = r.ReadLogKey();
            ICrisCallResult? result = null;
            try
            {
                result = _feature._callResultFactory.ReadJson( r.GetAfterHead(), _importOptions );
            }
            catch( Exception ex )
            {
                monitor.Error( $"Unable to read the result of command '{key}' received from '{_feature.Party.FullName}'.", ex );
            }
            _feature.OnExecuted( monitor, key, result );
        }
    }
}

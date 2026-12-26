using CK.AppIdentity.Cris;
using CK.AppIdentity.KeyManagement;
using CK.AppIdentity.TransportLayer;
using CK.Auth;
using CK.Core;
using CK.Cris;
using CK.IO.AuthCenter;
using CK.IO.Authentication;
using CK.IO.Authentication.Basic;
using CK.Testing;
using CK.Testing.Engine.AppIdentity.Cris;
using Microsoft.Extensions.DependencyInjection;
using NUnit.Framework;
using Shouldly;
using System;
using System.Linq;
using System.Threading.Tasks;
using static CK.Testing.MonitorTestHelper;

namespace CK.AppIdentity.AuthCenter.Tests;

/// <summary>
/// An Authentication Center designated by its full name: "Test/$A" &gt; "Test/$Hop" &gt; "Test/$Center", and A &gt; the
/// center (a star: every party has a link to its center). The hop is a remote of the center (it opens the sessions) and
/// relays the user's commands to A; the link of A to the center doesn't declare "AuthCenterRemote": A anchors the center
/// and uses it anchored ("AuthCenterRemote": { "Anchored": true } on this link), what it asks the center is sent on this link.
/// </summary>
[TestFixture]
public class AnchoredAuthCenterTests
{
    const int CenterPort = 37148;
    const int HopPort = 37149;

    static readonly Type[] _routing = [typeof( PartyRoutedCommandSender ),
                                       typeof( IPartySealedResult ),
                                       typeof( IGetKeyEventsQCommand ),
                                       typeof( IPartyKeyEvents ),
                                       typeof( KeyEventsHandler ),
                                       typeof( AnchoredKeyDirectory ),
                                       typeof( IVerifyRoutedProofQCommand ),
                                       typeof( IAuthCenterProofStatement ),
                                       typeof( ISystemListCommand ),
                                       typeof( IGetSystemListQCommand ),
                                       typeof( SystemListHandler )];

    sealed class Chain : IAsyncDisposable
    {
        public required RunningApplication Center { get; init; }
        public required RunningApplication Hop { get; init; }
        public required RunningApplication A { get; init; }

        public string CenterName => Center.ApplicationIdentityService.FullName.Path;
        public string HopName => Hop.ApplicationIdentityService.FullName.Path;
        public string AName => A.ApplicationIdentityService.FullName.Path;
        public AuthCenterApp.Browser Browser => Hop.Services.GetRequiredService<AuthCenterApp.Browser>();

        public async ValueTask DisposeAsync()
        {
            await A.DisposeAsync();
            await Hop.DisposeAsync();
            await Center.DisposeAsync();
        }

        // A request of the browser to the hop's endpoint: the hop opens the sessions.
        public async Task<object?> RequestAsync( Func<PocoDirectory, IAbstractCommand> create )
        {
            await using var scope = Hop.CreateAsyncScopeServices();
            var services = scope.ServiceProvider;
            var command = create( services.GetRequiredService<PocoDirectory>() );
            var result = (await services.GetRequiredService<RawCrisExecutor>().RawExecuteAsync( services, command )).Result;
            if( result is ISessionResult { Token: { } token } )
            {
                var center = Hop.ApplicationIdentityService.GetRequiredFeature<CrisAuthCenter>();
                Browser.Current = (await center.ReadTokenAsync( TestHelper.Monitor, token, DateTime.UtcNow )).ShouldNotBeNull().Info;
                Browser.Token = token;
            }
            return result;
        }
    }

    static async Task<Chain> StartAsync( Func<KeyCheckpoint, string>? anchor = null )
    {
        var center = await RunningApplication.CreateAsync( TestHelper.Monitor, isSender: false, withRemote: false, c =>
        {
            c["FullName"] = "Test/$Center";
            c["Remotes:Hop:KeyManagement:AutoTrustKey"] = "Once";
            c["Remotes:A:KeyManagement:AutoTrustKey"] = "Once";
            // The options of the AuthCenter are opt-in: its "Password" and "Weak" families.
            c["Defaults:AuthCenter:Password"] = "true";
            c["Defaults:AuthCenter:Weak"] = "true";
            c["Defaults:AuthCenterRemote"] = "true";
            c["Defaults:Transport:ListeningAddress:tcp"] = $"127.0.0.1:{CenterPort}";
        }, null, [.. RemoteAuthCenterTests._common, .. RemoteAuthCenterTests._centerTypes, .. _routing, typeof( VerifyRoutedProofHandler ), typeof( IRevokePartyCommand ), typeof( IReadmitPartyNameCommand ), typeof( RevokePartyHandler )] );
        try
        {
            var checkpoint = center.ApplicationIdentityService.GetRequiredFeature<ILocalKeys>().Checkpoint;
            string centerName = center.ApplicationIdentityService.FullName.Path;
            var hop = await RunningApplication.CreateAsync( TestHelper.Monitor, isSender: true, withRemote: false, c =>
            {
                c["FullName"] = "Test/$Hop";
                c["Remotes:Center:KeyManagement:AutoTrustKey"] = "Once";
                c["Remotes:Center:Address"] = $"tcp:127.0.0.1:{CenterPort}";
                c["Remotes:Center:AuthCenterRemote"] = "true";
                c["Remotes:A:KeyManagement:AutoTrustKey"] = "Once";
                c["Remotes:A:Transport:ListeningAddress:tcp"] = $"127.0.0.1:{HopPort}";
            }, RemoteAuthCenterTests.RemoteServices, [.. RemoteAuthCenterTests._common, .. RemoteAuthCenterTests._remoteTypes, typeof( AuthCenterFieldEncryptor ), .. _routing] );
            var a = await RunningApplication.CreateAsync( TestHelper.Monitor, isSender: true, withRemote: false, c =>
            {
                c["FullName"] = "Test/$A";
                c["Remotes:Hop:KeyManagement:AutoTrustKey"] = "Once";
                c["Remotes:Hop:Address"] = $"tcp:127.0.0.1:{HopPort}";
                c["Remotes:Center:Address"] = $"tcp:127.0.0.1:{CenterPort}";
                c[$"Local:KeyManagement:TrustAnchors:{centerName}"] = anchor?.Invoke( checkpoint ) ?? checkpoint.ToString();
                c["Remotes:Center:AuthCenterRemote:Anchored"] = "true";
            }, RunningApplication.WithHeartBeat( RemoteAuthCenterTests.RemoteServices ), [.. RemoteAuthCenterTests._common, .. _routing, typeof( RemoteAuthCenterFeatureDriver ), typeof( AuthCenterProofVerifier )] );
            var chain = new Chain { Center = center, Hop = hop, A = a };
            // The star: A is connected to the hop and to the center (with a wrong anchor, A doesn't trust the center).
            foreach( var r in a.ApplicationIdentityService.Remotes.Where( r => anchor == null || r.FullName.Path != centerName ) )
            {
                (await r.GetRequiredFeature<CrisChannelFeature>().WaitForAcceptedCommandsAsync( TimeSpan.FromSeconds( 30 ) )).ShouldBeTrue();
            }
            return chain;
        }
        catch
        {
            await center.DisposeAsync();
            throw;
        }
    }

    [Test]
    public async Task a_party_reads_the_tokens_and_checks_the_proofs_with_the_anchored_center_Async()
    {
        await using var c = await StartAsync();
        var a = c.A.ApplicationIdentityService;
        a.Remotes.ShouldContain( r => r.FullName.Path == c.CenterName, "A has a link to its center (a star)." );
        var aCenter = a.GetRequiredFeature<CrisAuthCenter>();
        aCenter.AuthCenter.ShouldBeNull();
        aCenter.AuthCenterFullName.ShouldBe( c.CenterName );
        a.GetRequiredFeature<IAuthCenterProofChecker>().ShouldBeOfType<AnchoredAuthCenter>();

        (await c.RequestAsync( pocos => pocos.Create<IBasicLoginCommand>( l => { l.UserName = "Albert"; l.Password = FakeActorDatabase.BasicPassword; } ) )).ShouldBeAssignableTo<ISessionResult>()!.Success.ShouldBeTrue();
        var token = c.Browser.Token.ShouldNotBeNull();
        var binding = c.Browser.Cookies.ShouldNotBeNull().BindingSecretHash;

        // The token is read with the keys of the center, asked to it and verified from the anchor.
        (await aCenter.ReadTokenAsync( TestHelper.Monitor, token, DateTime.UtcNow )).ShouldNotBeNull().Info.UnsafeActor.ActorName.ShouldBe( "Albert" );

        var verifier = new AuthCenterProofVerifier();
        var lastHop = a.Remotes.Single( r => r.FullName.Path == c.HopName );
        using var scope = c.A.CreateScopeServices();
        var hopKeys = c.Hop.ApplicationIdentityService.GetRequiredFeature<ILocalKeys>();
        byte[] command = [1, 2, 3];
        IAuthenticationCallEnvelope Sealed()
        {
            var e = RemoteAuthCenterTests.Proof( c.A, token, binding );
            (e.RoutedSeal, e.RoutedSignature) = RoutedCommandSeal.Create( hopKeys, c.AName, token, command, DateTime.UtcNow );
            return e;
        }

        // Directly from the session party: read here, at the Critical level.
        (await verifier.VerifyAsync( TestHelper.Monitor, scope.ServiceProvider, lastHop, null, RemoteAuthCenterTests.Proof( c.A, token, binding ) ))
            .ShouldNotBeNull().ActualActor.Level.ShouldBe( AuthLevel.Critical );
        // Routed by the session party: the center checks the seal and the session, its signed statement is verified here.
        (await verifier.VerifyAsync( TestHelper.Monitor, scope.ServiceProvider, lastHop, RemoteAuthCenterTests.Routed( c.A, c.HopName, command ), Sealed() ))
            .ShouldNotBeNull().ActualActor.Level.ShouldBe( AuthLevel.Critical );

        // The query carries the proof encrypted for the center: a hop would read neither the token nor the binding secret
        // hash.
        var anchored = a.GetRequiredFeature<AnchoredAuthCenter>();
        var nonce = new byte[AuthCenterProofStatement.NonceSize];
        var encrypted = (await anchored.EncryptProofAsync( TestHelper.Monitor, c.AName, nonce, token, binding )).ShouldNotBeNull();
        var sealedOne = Sealed();
        var query = AnchoredAuthCenter.CreateVerifyQuery( c.A.PocoDirectory, c.AName, nonce, encrypted, new RoutedProofSeal( sealedOne.RoutedSeal!, [1], sealedOne.RoutedSignature! ) );
        var w = new System.Buffers.ArrayBufferWriter<byte>();
        c.A.PocoDirectory.WriteJson( w, query, withType: true );
        var seen = System.Text.Encoding.UTF8.GetString( w.WrittenSpan );
        seen.ShouldNotContain( token );
        seen.ShouldNotContain( Convert.ToBase64String( binding ) );
        seen.ShouldNotContain( Convert.ToBase64String( binding ).Replace( '+', '-' ).Replace( '/', '_' ).TrimEnd( '=' ) );
        // Only the center decrypts it, for this destination and nonce.
        var centerKeys = c.Center.ApplicationIdentityService.GetRequiredFeature<ILocalKeys>();
        AuthCenterProofStatement.TryDecryptProof( TestHelper.Monitor, centerKeys, encrypted, c.AName, nonce, DateTime.UtcNow, out var t, out var b ).ShouldBeTrue();
        t.ShouldBe( token );
        b.ShouldBe( binding );
        AuthCenterProofStatement.TryDecryptProof( TestHelper.Monitor, centerKeys, encrypted, c.HopName, nonce, DateTime.UtcNow, out _, out _ ).ShouldBeFalse();

        // After a logout, the routed proof is refused at once (the center is asked); the direct one is still read here
        // (the liveness lag of an anchored center).
        await c.RequestAsync( pocos => pocos.Create<ILogoutSessionCommand>() );
        using( TestHelper.Monitor.CollectTexts( out var logs ) )
        {
            (await verifier.VerifyAsync( TestHelper.Monitor, scope.ServiceProvider, lastHop, RemoteAuthCenterTests.Routed( c.A, c.HopName, command ), Sealed() )).ShouldBeNull();
            logs.ShouldContain( $"The AuthCenter '{c.CenterName}' refused the user's proof routed to '{c.AName}' (its session or its seal)." );
        }
        (await verifier.VerifyAsync( TestHelper.Monitor, scope.ServiceProvider, lastHop, null, RemoteAuthCenterTests.Proof( c.A, token, binding ) )).ShouldNotBeNull();
    }

    [Test]
    public async Task an_anchoring_party_gets_the_encryption_keys_from_the_center_Async()
    {
        await using var c = await StartAsync();
        var directory = c.A.ApplicationIdentityService.GetRequiredFeature<IPartyEncryptionKeyDirectory>();
        var utcNow = DateTime.UtcNow;
        var centerKey = (await directory.GetPartyEncryptionKeyAsync( TestHelper.Monitor, c.CenterName )).ShouldNotBeNull();
        centerKey.PublicKey.ShouldBe( c.Center.ApplicationIdentityService.GetRequiredFeature<ILocalKeys>().GetEncryptionKey( utcNow ).PublicKey.ToArray() );
        // The hop publishes its key in its description: the center vouches for it.
        for( int i = 0; i < 100 && c.Center.ApplicationIdentityService.Remotes.Single( r => r.FullName.Path == c.HopName ).Description.EncryptionKey == null; ++i ) await Task.Delay( 100 );
        var hopKey = (await directory.GetPartyEncryptionKeyAsync( TestHelper.Monitor, c.HopName )).ShouldNotBeNull();
        hopKey.PublicKey.ShouldBe( c.Hop.ApplicationIdentityService.GetRequiredFeature<ILocalKeys>().GetEncryptionKey( utcNow ).PublicKey.ToArray() );
        (await directory.GetPartyEncryptionKeyAsync( TestHelper.Monitor, "Test/$Unknown/#Dev" )).ShouldBeNull();
    }

    [Test]
    public async Task with_a_wrong_anchor_the_tokens_of_the_center_are_refused_Async()
    {
        await using var c = await StartAsync( cp => $"{cp.Seq}:{new string( '0', 64 )}" );
        (await c.RequestAsync( pocos => pocos.Create<IBasicLoginCommand>( l => { l.UserName = "Albert"; l.Password = FakeActorDatabase.BasicPassword; } ) )).ShouldBeAssignableTo<ISessionResult>()!.Success.ShouldBeTrue();
        var token = c.Browser.Token.ShouldNotBeNull();
        // The key of the center doesn't match the anchor: A doesn't trust it (no channel), its tokens are refused.
        (await c.A.ApplicationIdentityService.GetRequiredFeature<CrisAuthCenter>().ReadTokenAsync( TestHelper.Monitor, token, DateTime.UtcNow )).ShouldBeNull();
        c.A.ApplicationIdentityService.Remotes.Single( r => r.FullName.Path == c.CenterName )
                                      .GetRequiredFeature<TransportFeature>().ConnectionAvailability.ShouldNotBe( ConnectionAvailability.Connected );
    }

    static async Task<bool> WaitForAsync( Func<bool> condition, int seconds = 40 )
    {
        for( int i = 0; i < seconds * 10; ++i )
        {
            if( condition() ) return true;
            await Task.Delay( 100 );
        }
        return false;
    }

    static Task<int?> RevokeAsync( Chain c, string fullName, byte[]? identity )
    {
        var center = c.Center.ApplicationIdentityService;
        var command = c.Center.PocoDirectory.Create<IRevokePartyCommand>( r =>
        {
            r.PartyFullName = fullName;
            r.Identity = identity;
        } );
        return new RevokePartyHandler().HandleAsync( TestHelper.Monitor, command, new CurrentLocalParty( center ) );
    }

    static int? SeqOf( RunningApplication app ) => app.ApplicationIdentityService.GetRequiredFeature<AuthCenterSystemList>().Current?.Seq;

    [Test]
    public async Task the_revocation_list_reaches_every_party_and_cuts_the_revoked_one_Async()
    {
        await using var c = await StartAsync();
        var a = c.A.ApplicationIdentityService;
        // A party unknown here: the list reaches A (relayed by the center and by the hop).
        var ghost = new byte[KeyEvent.HashSize];
        ghost[0] = 42;
        (await RevokeAsync( c, "Test/$Ghost/#Dev", ghost )).ShouldBe( 1 );
        (await WaitForAsync( () => SeqOf( c.Hop ) == 1 && SeqOf( c.A ) == 1 )).ShouldBeTrue( "Relayed by the hop, verified with the anchored keys on A." );
        a.GetRequiredFeature<ILocalKeys>().IsRevoked( ghost ).ShouldBeTrue();

        // A is revoked: the hop cuts it, and refuses it when it comes back.
        var aIdentity = a.GetRequiredFeature<ILocalKeys>().State.Head.GetIdentity( c.AName ).ToArray();
        (await RevokeAsync( c, c.AName, aIdentity )).ShouldBe( 2 );
        var hopToA = c.Hop.ApplicationIdentityService.Remotes.Single( r => r.FullName.Path == c.AName ).GetRequiredFeature<TransportFeature>();
        (await WaitForAsync( () => SeqOf( c.Hop ) == 2 && hopToA.RemoteKeys.IsRevoked )).ShouldBeTrue();
        // IsRevoked is true as soon as the revocations hold the pinned identity: the pin is cleared right after, when the
        // local keys signal the change to the remote keys.
        (await WaitForAsync( () => hopToA.RemoteKeys.TrustedEvent == null )).ShouldBeTrue( "The pin of a revoked identity is cleared." );
        var hopIssues = c.Hop.ApplicationIdentityService.GetRequiredFeature<TransportManagerFeature>();
        (await WaitForAsync( () => hopIssues.Find( c.AName )?.Kind == PeeringIssueKind.Revoked )).ShouldBeTrue();
        var aToHop = a.Remotes.Single( r => r.FullName.Path == c.HopName ).GetRequiredFeature<TransportFeature>();
        (await WaitForAsync( () => a.GetRequiredFeature<TransportManagerFeature>().Find( c.HopName )?.Kind == PeeringIssueKind.RevokedByRemote ))
            .ShouldBeTrue( "A reconnects and is refused by the hop." );
        aToHop.ConnectionAvailability.ShouldNotBe( ConnectionAvailability.Connected );

        // Its name is readmitted (it would incept again): its revoked identity stays refused.
        var readmit = c.Center.PocoDirectory.Create<IReadmitPartyNameCommand>( r => r.PartyFullName = c.AName );
        (await new RevokePartyHandler().HandleAsync( TestHelper.Monitor, readmit, new CurrentLocalParty( c.Center.ApplicationIdentityService ) )).ShouldBe( 3 );
        var hopKeys = c.Hop.ApplicationIdentityService.GetRequiredFeature<ILocalKeys>();
        (await WaitForAsync( () => SeqOf( c.Hop ) == 3 )).ShouldBeTrue();
        hopKeys.IsNameBanned( c.AName ).ShouldBeFalse();
        hopKeys.IsRevoked( aIdentity ).ShouldBeTrue();
    }

    [Test]
    public async Task a_list_that_is_not_signed_by_the_center_is_refused_Async()
    {
        await using var c = await StartAsync();
        var hop = c.Hop.ApplicationIdentityService;
        var forged = SystemList.Create( hop.GetRequiredFeature<ILocalKeys>(), 7, [], DateTime.UtcNow );
        using( TestHelper.Monitor.CollectTexts( out var logs ) )
        {
            (await c.A.ApplicationIdentityService.GetRequiredFeature<AuthCenterSystemList>()
                                                 .TryAdoptAsync( TestHelper.Monitor, forged.Encode(), c.A.ApplicationIdentityService.Remotes.Single( r => r.FullName.Path == c.HopName ) )).ShouldBeFalse();
            logs.ShouldContain( l => l.Contains( $"is not signed by its AuthCenter '{c.CenterName}'" ) );
        }
        SeqOf( c.A ).ShouldBeNull();
    }

    [Test]
    public async Task the_list_is_pulled_from_the_center_and_a_stale_one_raises_the_alarm_Async()
    {
        await using var c = await StartAsync();
        var hopRevocations = c.Hop.ApplicationIdentityService.GetRequiredFeature<AuthCenterSystemList>();
        var aRevocations = c.A.ApplicationIdentityService.GetRequiredFeature<AuthCenterSystemList>();
        var ghost = new byte[KeyEvent.HashSize];
        ghost[0] = 42;
        (await RevokeAsync( c, "Test/$Ghost/#Dev", ghost )).ShouldBe( 1 );
        (await WaitForAsync( () => SeqOf( c.Hop ) == 1 && SeqOf( c.A ) == 1 )).ShouldBeTrue();
        // The pull reaches the center: on the channel (the hop), as a routed command on its link (A). Up to date: nothing is adopted.
        using( TestHelper.Monitor.CollectTexts( out var logs ) )
        {
            (await hopRevocations.PullAsync( TestHelper.Monitor )).ShouldBeFalse();
            (await aRevocations.PullAsync( TestHelper.Monitor )).ShouldBeFalse();
            logs.ShouldNotContain( l => l.Contains( "revocation list" ) && (l.Contains( "Unable" ) || l.Contains( "can't be asked" )) );
        }
        // A list whose signature expired is stale: nothing newer reached the party.
        aRevocations.CheckStaleness( TestHelper.Monitor, DateTime.UtcNow ).ShouldBeFalse();
        using( TestHelper.Monitor.CollectTexts( out var logs ) )
        {
            var later = DateTime.UtcNow.AddDays( c.A.ApplicationIdentityService.GetRequiredFeature<ILocalKeys>().MaxSignatureDays + 1 );
            aRevocations.CheckStaleness( TestHelper.Monitor, later ).ShouldBeTrue();
            logs.ShouldContain( l => l.Contains( "is stale: its signature expired" ) );
        }
    }
}

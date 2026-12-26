using Microsoft.Extensions.DependencyInjection;
using CK.Testing;
using CK.Core;
using CK.Cris;
using CK.IO.Authentication;
using NUnit.Framework;
using Shouldly;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using static CK.Testing.MonitorTestHelper;

namespace CK.AppIdentity.AuthCenter.Tests;

/// <summary>
/// The session commands of a local AuthCenter (executed by the endpoint, their operations by the <see cref="AuthCenterOperationHandlers"/>).
/// </summary>
[TestFixture]
public class SessionCommandsTests
{
    static Task<ISessionResult> RefreshAsync( AuthCenterApp app ) => app.ExecuteSessionAsync( p => p.Create<IRefreshSessionCommand>() );

    static async Task<AuthCenterSession?> ReadSessionAsync( AuthCenterApp app )
    {
        var key = app.Caller.Issued[^1].SessionKey;
        AuthCenterSession.TryParseSessionKey( key, out var actorId, out var sessionId ).ShouldBeTrue();
        return await app.LocalCenter.Sessions.TryReadAsync( TestHelper.Monitor, actorId, sessionId );
    }

    [Test]
    public async Task refresh_rotates_the_secrets_and_a_replayed_secret_revokes_the_session_Async()
    {
        await using var app = await AuthCenterApp.StartAsync();
        (await app.LoginAsync( "Albert" )).Info.UnsafeActor.Level.ShouldBe( AuthLevel.Critical );
        var firstCookies = app.Caller.Cookies.ShouldNotBeNull();
        var firstEnd = (await ReadSessionAsync( app )).ShouldNotBeNull().Expires;
        await Task.Delay( 20 );

        var r = await RefreshAsync( app );
        r.Success.ShouldBeTrue();
        r.Token.ShouldNotBeNull();
        r.Info.UnsafeActor.Level.ShouldBe( AuthLevel.Normal, "The Critical level requires a login." );
        app.Caller.Current.Actor.ActorName.ShouldBe( "Albert" );
        var cookies = app.Caller.Cookies.ShouldNotBeNull();
        cookies.SessionKey.ShouldBe( firstCookies.SessionKey );
        cookies.RefreshSecretHash.ShouldNotBe( firstCookies.RefreshSecretHash );
        var refreshed = (await ReadSessionAsync( app )).ShouldNotBeNull();
        refreshed.Matches( cookies ).ShouldBeTrue();
        refreshed.Expires.ShouldBeGreaterThan( firstEnd, "The session slides." );
        app.Caller.Issued[^1].RefreshExpires.ShouldBe( refreshed.Expires );

        // The first secrets are presented again, after their grace window (see RefreshGraceTests): they have been stolen (or copied). The session is revoked.
        app.Clock.Advance( AuthCenterSession.RefreshGraceWindow );
        app.Caller.Cookies = firstCookies;
        var replay = await RefreshAsync( app );
        replay.Success.ShouldBeFalse();
        replay.UserMessages.ShouldHaveSingleItem().ResName.ShouldBe( "Authentication.InvalidSession" );
        app.Caller.Cookies.ShouldBeNull( "The endpoint secrets are cleared." );
        (await ReadSessionAsync( app )).ShouldBeNull();

        // Even the legitimate caller lost the session.
        app.Caller.Cookies = cookies;
        (await RefreshAsync( app )).Success.ShouldBeFalse();
    }

    [Test]
    public async Task the_session_operations_are_accepted_only_from_the_party_that_opened_the_session_Async()
    {
        await using var app = await AuthCenterApp.StartAsync();
        (await app.LoginAsync( "Albert" )).Success.ShouldBeTrue();
        (await ReadSessionAsync( app )).ShouldNotBeNull().SessionParty.ShouldBe( app.Identity.FullName.Path );
        var cookies = app.Caller.Cookies.ShouldNotBeNull();

        // Another party that saw a token knows the session key, not its secrets: with other secrets, it is refused and the
        // session is kept (the session key alone can't end it).
        app.Caller.CallerParty = "Test/$Other";
        app.Caller.Cookies = cookies with { RefreshSecretHash = AuthCenterApp.Hash( "forged" ), BindingSecretHash = AuthCenterApp.Hash( "forged" ) };
        using( TestHelper.Monitor.CollectTexts( out var texts ) )
        {
            (await RefreshAsync( app )).Success.ShouldBeFalse();
            texts.ShouldContain( t => t.Contains( "is presented by 'Test/$Other': refused" ) );
        }
        (await ReadSessionAsync( app )).ShouldNotBeNull();

        // The same cookies presented through another party: they have been stolen. The session is revoked.
        app.Caller.Cookies = cookies;

        using( TestHelper.Monitor.CollectTexts( out var texts ) )
        {
            var r = await RefreshAsync( app );
            r.Success.ShouldBeFalse();
            r.UserMessages.ShouldHaveSingleItem().ResName.ShouldBe( "Authentication.InvalidSession" );
            texts.ShouldContain( t => t.Contains( "is presented by 'Test/$Other': the session is revoked" ) );
        }
        (await ReadSessionAsync( app )).ShouldBeNull();

        // Even the legitimate party lost the session.
        app.Caller.CallerParty = null;
        app.Caller.Cookies = cookies;
        (await RefreshAsync( app )).Success.ShouldBeFalse();
    }

    [Test]
    public async Task refresh_reads_the_actors_again_Async()
    {
        await using var app = await AuthCenterApp.StartAsync();
        await app.LoginAsync( "Operator" );
        app.Services.Services.GetRequiredService<FakeActorDatabase>().Disabled.Add( 42 );
        try
        {
            var r = await RefreshAsync( app );
            r.Success.ShouldBeFalse();
            r.UserMessages.ShouldHaveSingleItem().ResName.ShouldBe( "Authentication.InvalidActor" );
            (await ReadSessionAsync( app )).ShouldBeNull();
        }
        finally
        {
            app.Services.Services.GetRequiredService<FakeActorDatabase>().Disabled.Remove( 42 );
        }
        (await RefreshAsync( app )).UserMessages.ShouldHaveSingleItem().ResName.ShouldBe( "Authentication.NoSession" );
    }

    [Test]
    public async Task logout_ends_the_session_but_the_session_key_alone_proves_nothing_Async()
    {
        await using var app = await AuthCenterApp.StartAsync();
        await app.LoginAsync( "Operator" );
        var cookies = app.Caller.Cookies.ShouldNotBeNull();

        // The session key is not a secret: with other secrets, a logout deletes nothing.
        app.Caller.Cookies = cookies with { RefreshSecretHash = AuthCenterApp.Hash( "forged" ), BindingSecretHash = AuthCenterApp.Hash( "forged" ) };
        await app.ExecuteAsync( p => p.Create<ILogoutSessionCommand>() );
        app.Caller.Cookies.ShouldBeNull();
        (await ReadSessionAsync( app )).ShouldNotBeNull();

        app.Caller.Cookies = cookies;
        await app.ExecuteAsync( p => p.Create<ILogoutSessionCommand>() );
        app.Caller.Cookies.ShouldBeNull();
        (await ReadSessionAsync( app )).ShouldBeNull();
    }

    [Test]
    public async Task impersonation_is_refused_by_default_Async()
    {
        await using var app = await AuthCenterApp.StartAsync();
        await app.LoginAsync( "Albert" );
        var r = await app.ExecuteSessionAsync( p => p.Create<IImpersonateCommand>( c => c.TargetActorName = "Robert" ) );
        r.Success.ShouldBeFalse();
        r.UserMessages.ShouldHaveSingleItem().ResName.ShouldBe( "Authentication.ImpersonationNotAllowed" );
    }

    [Test]
    public async Task impersonation_and_its_end_Async()
    {
        await using var app = await AuthCenterApp.StartAsync( allowImpersonation: true );

        // A weak actor (Unsafe) cannot impersonate.
        await app.LoginAsync( "Operator" );
        (await app.ExecuteSessionAsync( p => p.Create<IImpersonateCommand>( c => c.TargetActorName = "Robert" ) ))
            .UserMessages.ShouldHaveSingleItem().ResName.ShouldBe( "Authentication.CriticalLevelRequired" );

        await app.LoginAsync( "Albert" );
        (await app.ExecuteSessionAsync( p => p.Create<IImpersonateCommand>( c => { c.TargetActorId = 3713; c.TargetActorName = "Robert"; } ) ))
            .UserMessages.ShouldHaveSingleItem().ResName.ShouldBe( "Authentication.InvalidImpersonation" );
        (await app.ExecuteSessionAsync( p => p.Create<IImpersonateCommand>( c => c.TargetActorId = 3712 ) ))
            .UserMessages.ShouldHaveSingleItem().ResName.ShouldBe( "Authentication.InvalidImpersonation" );

        var r = await app.ExecuteSessionAsync( p => p.Create<IImpersonateCommand>( c => c.TargetActorName = "Robert" ) );
        r.Success.ShouldBeTrue();
        app.Caller.Current.IsImpersonated.ShouldBeTrue();
        app.Caller.Current.ActualActor.ActorName.ShouldBe( "Albert" );
        app.Caller.Current.Actor.ActorName.ShouldBe( "Robert" );
        (await ReadSessionAsync( app )).ShouldNotBeNull().ActorId.ShouldBe( 3713 );

        // The impersonation survives a refresh.
        (await RefreshAsync( app )).Success.ShouldBeTrue();
        app.Caller.Current.Actor.ActorName.ShouldBe( "Robert" );
        app.Caller.Current.ActualActor.ActorName.ShouldBe( "Albert" );

        // And it ends.
        (await app.ExecuteSessionAsync( p => p.Create<IClearImpersonationCommand>() )).Success.ShouldBeTrue();
        app.Caller.Current.IsImpersonated.ShouldBeFalse();
        app.Caller.Current.Actor.ActorName.ShouldBe( "Albert" );
        (await ReadSessionAsync( app )).ShouldNotBeNull().ActorId.ShouldBe( 3712 );
    }

    [Test]
    public async Task the_login_schemes_are_the_provider_names_Async()
    {
        await using var app = await AuthCenterApp.StartAsync();
        var schemes = (IList<ILoginSchemeInfo>)(await app.ExecuteAsync( p => p.Create<IGetLoginSchemesQCommand>() )).ShouldNotBeNull();
        schemes.Select( s => (s.Name, s.CriticalLifetime) ).ShouldBe( [("Basic", TimeSpan.FromMinutes( 5 )), ("Weak", TimeSpan.Zero)] );
    }

    [Test]
    public async Task a_scheme_has_its_own_Critical_lifetime_Async()
    {
        await using var app = await AuthCenterApp.StartAsync( c =>
        {
            c["FullName"] = "D/$App";
            // The "Defaults" enable the option, the party gives its setting.
            c["Defaults:AuthCenter:Password"] = "true";
            c["Local:AuthCenter:Password:CriticalLifetime"] = "00:01:00";
            c["Tenants:Acme:FullName"] = "Acme/$Acme";
            c["Tenants:Acme:Local:AuthCenter:Password:CriticalLifetime"] = "0";
        } );
        var schemes = (IList<ILoginSchemeInfo>)(await app.ExecuteAsync( p => p.Create<IGetLoginSchemesQCommand>() )).ShouldNotBeNull();
        schemes.Select( s => (s.Name, s.CriticalLifetime) ).ShouldBe( [("Basic", TimeSpan.FromMinutes( 1 ))] );
        var info = (await app.LoginAsync( "Albert" )).Info;
        info.UnsafeActor.Level.ShouldBe( AuthLevel.Critical );
        var session = (await ReadSessionAsync( app )).ShouldNotBeNull();
        app.Caller.Current.CriticalExpires.ShouldNotBeNull().ShouldBe( session.Expires - app.LocalCenter.Options.SessionLifetime + TimeSpan.FromMinutes( 1 ), TimeSpan.FromSeconds( 1 ) );
        // The tenant is another Authentication Center: its password never elevates.
        app.Identity.TenantDomains.Single().GetRequiredFeature<LocalAuthCenter>()
                    .FindSchemeFamily( "Basic" ).ShouldNotBeNull().GetCriticalLifetime( "Basic" ).ShouldBe( TimeSpan.Zero );
    }

    [Test]
    public async Task a_scheme_is_available_only_through_an_enabled_family_Async()
    {
        // The "Weak" option of the AuthCenter turned off: its scheme is neither listed nor accepted, although its provider is
        // registered.
        await using var app = await AuthCenterApp.StartAsync( c =>
        {
            AuthCenterApp.LocalAuthCenter( c );
            c["Local:AuthCenter:Weak"] = "false";
        }, withBasicProvider: false );
        app.LocalCenter.SchemeFamilies.ShouldNotContain( f => f.ProviderName == "Weak" );
        var schemes = (IList<ILoginSchemeInfo>)(await app.ExecuteAsync( p => p.Create<IGetLoginSchemesQCommand>() )).ShouldNotBeNull();
        schemes.ShouldBeEmpty();
        var login = await app.LoginAsync( "Operator" );
        login.Success.ShouldBeFalse();
        // The "Password" family is there, but without its provider the "Basic" scheme is not available.
        app.LocalCenter.FindSchemeFamily( "Basic" ).ShouldNotBeNull();
    }

    [Test]
    public async Task without_a_scheme_family_package_its_schemes_do_not_exist_Async()
    {
        // The configuration has no "AuthCenter:Oidc" section (it would be an error without the package).
        await using var app = await AuthCenterApp.StartAsync( withOidc: false );
        app.LocalCenter.SchemeFamilies.ShouldNotContain( f => f.ProviderName == "Oidc" );
        var start = await app.ExecuteAsync( p => p.Create<IStartLoginCommand>( c => c.Scheme = "Oidc.Test" ) );
        start.ShouldBeAssignableTo<ICrisResultError>().ShouldNotBeNull().Errors.Select( e => e.Text ).ShouldContain( "Unknown login scheme 'Oidc.Test'." );
    }
}

[TestFixture]
public class SessionPurgeTests
{
    [Test]
    public async Task the_purge_deletes_the_expired_sessions_Async()
    {
        await using var app = await AuthCenterApp.StartAsync();
        var local = app.LocalCenter;
        var store = local.Sessions;
        var utcNow = System.DateTime.UtcNow;
        var lifetime = local.Options.SessionLifetime;
        var root = app.Identity.LocalFileStore.FolderPath.Combine( "AuthCenter/Sessions" );
        // The test store persists between runs: starts clean.
        if( System.IO.Directory.Exists( root ) ) System.IO.Directory.Delete( root, recursive: true );

        async Task<AuthCenterSession> SaveAsync( int actorId, System.DateTime expires, System.DateTime lastWrite )
        {
            var s = new AuthCenterSession( AuthCenterSession.NewSessionId(), actorId, actorId, utcNow, expires, false, "D", "P", AuthCenterApp.Hash( "r" ), AuthCenterApp.Hash( "b" ) );
            await store.SaveAsync( s );
            System.IO.File.SetLastWriteTimeUtc( root.AppendPart( actorId.ToString() ).AppendPart( s.SessionId ), lastWrite );
            return s;
        }
        var expired = await SaveAsync( 1001, utcNow.AddHours( -1 ), utcNow - lifetime - System.TimeSpan.FromHours( 1 ) );
        var alive = await SaveAsync( 1002, utcNow.AddHours( 1 ), utcNow - lifetime - System.TimeSpan.FromHours( 1 ) );
        var recent = await SaveAsync( 1003, utcNow.AddHours( -1 ), utcNow );
        // A candidate that cannot be read cannot be used: it is deleted.
        var corrupted = AuthCenterSession.NewSessionId();
        System.IO.File.WriteAllText( root.AppendPart( "1002" ).AppendPart( corrupted ), "not a session" );
        System.IO.File.SetLastWriteTimeUtc( root.AppendPart( "1002" ).AppendPart( corrupted ), utcNow - lifetime - System.TimeSpan.FromHours( 1 ) );

        (await store.PurgeExpiredAsync( TestHelper.Monitor, utcNow, lifetime )).ShouldBe( 2 );

        (await store.TryReadAsync( TestHelper.Monitor, 1001, expired.SessionId )).ShouldBeNull();
        System.IO.Directory.Exists( root.AppendPart( "1001" ) ).ShouldBeFalse( "The empty actor folder is removed." );
        (await store.TryReadAsync( TestHelper.Monitor, 1002, alive.SessionId )).ShouldNotBeNull( "Its end is checked: it is alive." );
        System.IO.File.Exists( root.AppendPart( "1002" ).AppendPart( corrupted ) ).ShouldBeFalse();
        // Written now: not a candidate (it is refused when presented, and purged later).
        (await store.TryReadAsync( TestHelper.Monitor, 1003, recent.SessionId )).ShouldNotBeNull();

        // A session saved after the purge recreates its actor folder.
        await SaveAsync( 1001, utcNow.AddHours( 1 ), utcNow );
    }
}

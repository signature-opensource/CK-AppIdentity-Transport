using Microsoft.Extensions.DependencyInjection;
using CK.Testing;
using CK.AppIdentity.AuthCenter.Oidc;
using CK.Core;
using CK.Cris;
using CK.IO.Authentication;
using CK.Monitoring;
using NUnit.Framework;
using Shouldly;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using static CK.Testing.MonitorTestHelper;

namespace CK.AppIdentity.AuthCenter.Tests;

/// <summary>
/// The OpenID Connect logins of a local AuthCenter (<see cref="AuthCenterOidc"/>, <see cref="AuthCenterOperationHandlers"/>)
/// against the <see cref="FakeIdentityProvider"/>.
/// </summary>
[TestFixture]
public class OidcTests
{
    const string Callback = "https://front.example.com/.auth/oidc/callback";

    static Action<MutableConfigurationSection> Configuration( FakeIdentityProvider idp, Action<MutableConfigurationSection>? more = null )
    {
        return c =>
        {
            AuthCenterApp.LocalAuthCenter( c );
            c["Local:AuthCenter:Oidc:Schemes:Test:Authority"] = idp.BaseUrl;
            c["Local:AuthCenter:Oidc:Schemes:Test:ClientId"] = FakeIdentityProvider.ClientId;
            c["Local:AuthCenter:Oidc:Schemes:Test:ClientSecret"] = FakeIdentityProvider.ClientSecret;
            c["Local:AuthCenter:Oidc:Schemes:Test:Scopes"] = "openid profile";
            // The accepted callbacks are on the origins of the parties: here, the AuthCenter is its own front.
            c["Local:PublicUrl"] = "https://front.example.com";
            more?.Invoke( c );
        };
    }

    static async Task<object?> StartAsync( AuthCenterApp app, string scheme = "Oidc.Test", string? returnUrl = "/home", bool rememberMe = true, bool critical = false, bool bind = false )
    {
        return await app.ExecuteAsync( p => p.Create<IStartLoginCommand>( c =>
        {
            c.Scheme = scheme;
            c.ReturnUrl = returnUrl;
            c.RememberMe = rememberMe;
            c.InlineMode = true;
            c.Critical = critical;
            c.BindToCurrentActor = bind;
        } ) );
    }

    static Task<ISessionResult> CallbackAsync( AuthCenterApp app, string state, string code, string? error = null )
    {
        return app.ExecuteSessionAsync( p => p.Create<IRemoteLoginCallbackCommand>( c =>
        {
            c.State = state;
            c.Code = code;
            c.Error = error;
        } ) );
    }

    static IEnumerable<string> Errors( object? result ) => result.ShouldBeAssignableTo<ICrisResultError>().ShouldNotBeNull().Errors.Select( e => e.Text );

    [Test]
    public async Task an_oidc_login_opens_a_session_Async()
    {
        using var idp = new FakeIdentityProvider();
        await using var app = await AuthCenterApp.StartAsync( Configuration( idp ) );

        var start = (RedirectedUrl)(await StartAsync( app )).ShouldNotBeNull();
        start.IsInline.ShouldBeTrue();
        start.Url.ShouldStartWith( idp.BaseUrl + "/authorize?" );
        start.Url.ShouldContain( "scope=openid%20profile" );
        start.Url.ShouldContain( "redirect_uri=" + Uri.EscapeDataString( Callback ) );
        app.Caller.RemoteLoginCorrelation.ShouldNotBeNull( "The endpoint prepared the correlation." );
        app.LocalCenter.PendingRemoteLogins.Count.ShouldBe( 1 );

        var (redirect, code, state) = idp.Authorize( start.Url, "albert-sub" );
        redirect.ShouldBe( Callback );
        var r = await CallbackAsync( app, state, code );
        r.Success.ShouldBeTrue();
        r.RememberMe.ShouldBeTrue();
        r.Info.UnsafeActor.ActorName.ShouldBe( "Albert" );
        app.Caller.Current.Actor.ActorName.ShouldBe( "Albert" );
        idp.LastAuthMethod.ShouldBe( "client_secret_basic", "The default of OpenID Connect when the provider announces nothing." );
        var payload = app.Services.Services.GetRequiredService<FakeOidcLoginProvider>().LastPayload.ShouldNotBeNull();
        payload.SchemeSuffix.ShouldBe( "Test" );
        payload.Sub.ShouldBe( "albert-sub" );
        app.LocalCenter.PendingRemoteLogins.Count.ShouldBe( 0, "The pending login is consumed." );

        // A replayed callback finds no pending login.
        var replay = await CallbackAsync( app, state, code );
        replay.Success.ShouldBeFalse();
        replay.UserMessages.ShouldHaveSingleItem().ResName.ShouldBe( "Authentication.RemoteLoginExpired" );
        idp.RedeemCount.ShouldBe( 1 );
    }

    [Test]
    public async Task the_user_data_of_the_start_reach_the_login_context_of_the_callback_Async()
    {
        using var idp = new FakeIdentityProvider();
        await using var app = await AuthCenterApp.StartAsync( Configuration( idp ), recordLogins: true );

        var start = (RedirectedUrl)(await app.ExecuteAsync( p => p.Create<IStartLoginCommand>( c =>
        {
            c.Scheme = "Oidc.Test";
            c.InlineMode = true;
            c.UserData.Add( "InvitationToken", "T" );
        } ) )).ShouldNotBeNull();
        var (_, code, state) = idp.Authorize( start.Url, "albert-sub" );

        AuthCenterApp.RecordingLoginValidator.LastUserData = null;
        (await CallbackAsync( app, state, code )).Success.ShouldBeTrue();
        AuthCenterApp.RecordingLoginValidator.LastUserData.ShouldNotBeNull()["InvitationToken"].ShouldBe( "T", "Kept by the AuthCenter: the callback doesn't carry them." );
    }

    [Test]
    public async Task an_unbound_identity_cannot_log_in_Async()
    {
        using var idp = new FakeIdentityProvider();
        await using var app = await AuthCenterApp.StartAsync( Configuration( idp ) );
        var start = (RedirectedUrl)(await StartAsync( app )).ShouldNotBeNull();
        var (_, code, state) = idp.Authorize( start.Url, "nobody-sub" );
        var r = await CallbackAsync( app, state, code );
        r.Success.ShouldBeFalse();
        r.Token.ShouldBeNull();
        app.Caller.Issued.ShouldBeEmpty();
    }

    static async Task<ISessionResult> LoginAsync( AuthCenterApp app, FakeIdentityProvider idp, string sub )
    {
        var start = (RedirectedUrl)(await StartAsync( app )).ShouldNotBeNull();
        var (_, code, state) = idp.Authorize( start.Url, sub );
        return await CallbackAsync( app, state, code );
    }

    [Test]
    public async Task the_claims_are_kept_as_received_without_the_protocol_ones_Async()
    {
        using var idp = new FakeIdentityProvider();
        idp.IdTokenClaims["name"] = "Albert Einstein";
        idp.IdTokenClaims["email_verified"] = true;
        idp.IdTokenClaims["address"] = new Dictionary<string, object> { ["country"] = "CH" };
        idp.IdTokenClaims["groups"] = new[] { "physics", "patents" };
        await using var app = await AuthCenterApp.StartAsync( Configuration( idp, c => c["Local:AuthCenter:Oidc:Schemes:Test:ExcludedClaims:0"] = "groups" ) );

        (await LoginAsync( app, idp, "albert-sub" )).Success.ShouldBeTrue();
        var claims = System.Text.Json.Nodes.JsonNode.Parse( app.Services.Services.GetRequiredService<FakeOidcLoginProvider>().LastPayload.ShouldNotBeNull().Claims )!.AsObject();
        claims["name"]!.GetValue<string>().ShouldBe( "Albert Einstein" );
        claims["email_verified"]!.GetValue<bool>().ShouldBeTrue( "A boolean stays a boolean." );
        claims["address"]!["country"]!.GetValue<string>().ShouldBe( "CH", "An object stays an object." );
        claims.ContainsKey( "groups" ).ShouldBeFalse( "Excluded by the configuration." );
        foreach( var p in AuthCenterOidc.ProtocolClaims )
        {
            claims.ContainsKey( p ).ShouldBeFalse( $"'{p}' is a protocol claim (or the identity)." );
        }
        idp.UserInfoCount.ShouldBe( 0, "UserInfo is not called by default." );
    }

    [Test]
    public async Task UserInfo_completes_the_claims_and_must_be_about_the_same_subject_Async()
    {
        using var idp = new FakeIdentityProvider();
        idp.IdTokenClaims["name"] = "From the identity token";
        idp.UserInfoClaims = new Dictionary<string, object> { ["name"] = "From UserInfo", ["email"] = "albert@example.com" };
        await using var app = await AuthCenterApp.StartAsync( Configuration( idp, c => c["Local:AuthCenter:Oidc:Schemes:Test:GetClaimsFromUserInfoEndpoint"] = "true" ) );

        (await LoginAsync( app, idp, "albert-sub" )).Success.ShouldBeTrue();
        idp.UserInfoCount.ShouldBe( 1 );
        var claims = System.Text.Json.Nodes.JsonNode.Parse( app.Services.Services.GetRequiredService<FakeOidcLoginProvider>().LastPayload.ShouldNotBeNull().Claims )!.AsObject();
        claims["email"]!.GetValue<string>().ShouldBe( "albert@example.com" );
        claims["name"]!.GetValue<string>().ShouldBe( "From the identity token", "On a conflict, the signed identity token wins." );

        // A UserInfo about another subject fails the login.
        idp.UserInfoSub = "someone-else";
        var r = await LoginAsync( app, idp, "albert-sub" );
        r.Success.ShouldBeFalse();
        r.UserMessages.ShouldHaveSingleItem().ResName.ShouldBe( "Authentication.RemoteLoginFailed" );
    }

    [Test]
    public async Task an_account_is_created_only_when_the_scheme_allows_it_Async()
    {
        using var idp = new FakeIdentityProvider();
        AuthCenterApp.FakeAutoCreateAccount.CallCount = 0;
        await using( var app = await AuthCenterApp.StartAsync( Configuration( idp ), createAccounts: true ) )
        {
            (await LoginAsync( app, idp, "unknown-sub" )).Success.ShouldBeFalse();
            AuthCenterApp.FakeAutoCreateAccount.CallCount.ShouldBe( 0, "AllowAccountCreation is false by default: the service is not even called." );
        }
        await using( var app = await AuthCenterApp.StartAsync( Configuration( idp, c => c["Local:AuthCenter:Oidc:Schemes:Test:AllowAccountCreation"] = "true" ), createAccounts: true ) )
        {
            var r = await LoginAsync( app, idp, "unknown-sub" );
            r.Success.ShouldBeTrue();
            r.Info.UnsafeActor.ActorName.ShouldBe( "Created" );
            AuthCenterApp.FakeAutoCreateAccount.CallCount.ShouldBe( 1 );
        }
    }

    [Test]
    public async Task a_login_can_only_be_completed_by_the_caller_that_started_it_Async()
    {
        using var idp = new FakeIdentityProvider();
        await using var app = await AuthCenterApp.StartAsync( Configuration( idp ) );
        var start = (RedirectedUrl)(await StartAsync( app )).ShouldNotBeNull();
        var (_, code, state) = idp.Authorize( start.Url, "albert-sub" );

        // Login CSRF: the code and the state of the attacker's login reach the victim's browser, that has another correlation.
        app.Caller.RemoteLoginCorrelation = AuthCenterApp.Hash( "another-browser" );
        var r = await CallbackAsync( app, state, code );
        r.Success.ShouldBeFalse();
        r.UserMessages.ShouldHaveSingleItem().ResName.ShouldBe( "Authentication.RemoteLoginCorrelation" );
        idp.RedeemCount.ShouldBe( 0, "The code is not redeemed." );
        app.Caller.Issued.ShouldBeEmpty();
    }

    [Test]
    public async Task the_provider_error_is_a_failure_Async()
    {
        using var idp = new FakeIdentityProvider();
        await using var app = await AuthCenterApp.StartAsync( Configuration( idp ) );
        var start = (RedirectedUrl)(await StartAsync( app )).ShouldNotBeNull();
        var (_, _, state) = idp.Authorize( start.Url, "albert-sub" );
        var r = await CallbackAsync( app, state, "", "access_denied" );
        r.Success.ShouldBeFalse();
        r.UserMessages.ShouldHaveSingleItem().ResName.ShouldBe( "Authentication.RemoteLoginRefused" );
    }

    [TestCase( "issuer" )]
    [TestCase( "audience" )]
    [TestCase( "nonce" )]
    [TestCase( "at_hash" )]
    public async Task an_invalid_identity_token_is_refused_Async( string what )
    {
        using var idp = new FakeIdentityProvider();
        await using var app = await AuthCenterApp.StartAsync( Configuration( idp ) );
        switch( what )
        {
            case "issuer": idp.TokenIssuer = "https://evil.example.com"; break;
            case "audience": idp.TokenAudience = "another-client"; break;
            case "nonce": idp.TokenNonce = "a-replayed-nonce"; break;
            case "at_hash": idp.TokenAtHash = "not-the-hash-of-the-access-token"; break;
        }
        var start = (RedirectedUrl)(await StartAsync( app )).ShouldNotBeNull();
        var (_, code, state) = idp.Authorize( start.Url, "albert-sub" );
        var r = await CallbackAsync( app, state, code );
        r.Success.ShouldBeFalse();
        r.UserMessages.ShouldHaveSingleItem().ResName.ShouldBe( "Authentication.RemoteLoginFailed" );
        app.Caller.Issued.ShouldBeEmpty();
    }

    [Test]
    public async Task the_start_is_validated_Async()
    {
        using var idp = new FakeIdentityProvider();
        await using var app = await AuthCenterApp.StartAsync( Configuration( idp ) );

        Errors( await StartAsync( app, scheme: "Oidc.Unknown" ) ).ShouldContain( "Unknown login scheme 'Oidc.Unknown'." );
        Errors( await StartAsync( app, returnUrl: "https://evil.example.com/" ) ).ShouldContain( "The return URL must be a relative path." );
        Errors( await StartAsync( app, returnUrl: "//evil.example.com/" ) ).ShouldContain( "The return URL must be a relative path." );

        app.Caller.RemoteLoginCallbackUrl = "https://other-front.example.com/.auth/oidc/callback";
        Errors( await StartAsync( app ) ).ShouldContain( "The callback 'https://other-front.example.com/.auth/oidc/callback' is not allowed for the scheme 'Oidc.Test'." );
        app.Caller.RemoteLoginCallbackUrl = null;
        Errors( await StartAsync( app ) ).ShouldContain( "This endpoint cannot receive remote logins." );

        app.LocalCenter.PendingRemoteLogins.Count.ShouldBe( 0 );
    }

    [Test]
    public async Task the_issuer_announced_by_the_provider_must_be_the_configured_one_Async()
    {
        using var idp = new FakeIdentityProvider();
        await using var app = await AuthCenterApp.StartAsync( Configuration( idp, c => c["Local:AuthCenter:Oidc:Schemes:Test:Issuer"] = "https://expected.example.com" ) );
        using( TestHelper.Monitor.CollectTexts( out var texts ) )
        {
            (await StartAsync( app )).ShouldBeAssignableTo<ICrisResultError>();
            texts.ShouldContain( t => t.Contains( "announces the issuer" ) );
        }
    }

    [Test]
    public async Task the_oidc_schemes_are_listed_Async()
    {
        using var idp = new FakeIdentityProvider();
        await using var app = await AuthCenterApp.StartAsync( Configuration( idp ) );
        var schemes = ((IList<ILoginSchemeInfo>)(await app.ExecuteAsync( p => p.Create<IGetLoginSchemesQCommand>() )).ShouldNotBeNull()).Select( s => s.Name ).ToList();
        schemes.ShouldContain( "Oidc.Test" );
        schemes.ShouldNotContain( "Oidc" );
    }

    [Test]
    public async Task the_Critical_level_of_an_oidc_login_starts_with_the_authentication_at_the_provider_Async()
    {
        using var idp = new FakeIdentityProvider();
        await using var app = await AuthCenterApp.StartAsync( Configuration( idp ) );

        // No auth_time: the provider doesn't tell when the user authenticated.
        (await LoginAsync( app, idp )).Info.UnsafeActor.Level.ShouldBe( AuthLevel.Normal );
        idp.LastPrompt.ShouldBeNull();

        // A provider session older than the Critical lifetime (5 minutes): a single sign-on login is Normal.
        idp.SessionStart = DateTime.UtcNow.AddHours( -1 );
        (await LoginAsync( app, idp )).Info.UnsafeActor.Level.ShouldBe( AuthLevel.Normal );

        // A recent one: Critical, until 5 minutes after the authentication at the provider (not after the login).
        var authenticated = DateTime.UtcNow.AddMinutes( -2 );
        idp.SessionStart = authenticated;
        var recent = await LoginAsync( app, idp );
        recent.Info.UnsafeActor.Level.ShouldBe( AuthLevel.Critical );
        recent.Info.CriticalExpires.ShouldNotBeNull().ShouldBe( authenticated.AddMinutes( 5 ), TimeSpan.FromSeconds( 2 ) );

        // A Critical login: the provider must authenticate the user again (its old session doesn't count).
        idp.SessionStart = DateTime.UtcNow.AddHours( -1 );
        var critical = await LoginAsync( app, idp, critical: true );
        idp.LastPrompt.ShouldBe( "login" );
        critical.Info.UnsafeActor.Level.ShouldBe( AuthLevel.Critical );

        // A provider that ignores the request gives a Normal login.
        idp.IgnoresForcedLogin = true;
        (await LoginAsync( app, idp, critical: true )).Info.UnsafeActor.Level.ShouldBe( AuthLevel.Normal );
    }

    [Test]
    public async Task a_scheme_with_a_zero_Critical_lifetime_never_elevates_Async()
    {
        using var idp = new FakeIdentityProvider();
        await using var app = await AuthCenterApp.StartAsync( Configuration( idp, c => c["Local:AuthCenter:Oidc:Schemes:Test:CriticalLifetime"] = "00:00:00" ) );
        var schemes = ((IList<ILoginSchemeInfo>)(await app.ExecuteAsync( p => p.Create<IGetLoginSchemesQCommand>() )).ShouldNotBeNull())
                        .ToDictionary( s => s.Name, s => s.CriticalLifetime );
        schemes["Oidc.Test"].ShouldBe( TimeSpan.Zero );
        schemes["Weak"].ShouldBe( TimeSpan.Zero, "Its actors are weak." );
        (await LoginAsync( app, idp, critical: true )).Info.UnsafeActor.Level.ShouldBe( AuthLevel.Normal );
    }

    [TestCase( "Authority", "ftp://idp.example.com", "Authority' must be an absolute https URL" )]
    [TestCase( "Authority", "http://idp.example.com", "Authority' must be an absolute https URL" )]
    [TestCase( "ClientSecret", "", "ClientSecret' is required." )]
    [TestCase( "TokenEndpointAuthMethod", "private_key_jwt", "TokenEndpointAuthMethod' must be" )]
    [TestCase( "CriticalLifetime", "-00:01:00", "0 when the scheme never elevates to the Critical level" )]
    [TestCase( "CriticalLifetime", "2.00:00:00", "the CriticalLifetime of the 'Oidc.Test' scheme (2.00:00:00) cannot exceed the SessionLifetime" )]
    public async Task invalid_oidc_configurations_are_errors_Async( string key, string value, string message )
    {
        using var idp = new FakeIdentityProvider();
        using var logs = GrandOutput.Default.ShouldNotBeNull().CreateMemoryCollector( 200 );
        await Should.ThrowAsync<Exception>( () => AuthCenterApp.StartAsync( Configuration( idp, c => c[$"Local:AuthCenter:Oidc:Schemes:Test:{key}"] = value ) ) );
        await AuthCenterFeatureTests.ShouldLogAsync( logs, message );
    }

    static async Task<ISessionResult> LoginAsync( AuthCenterApp app, FakeIdentityProvider idp, bool critical = false )
    {
        var start = (RedirectedUrl)(await StartAsync( app, critical: critical )).ShouldNotBeNull();
        var (_, code, state) = idp.Authorize( start.Url, "albert-sub" );
        return await CallbackAsync( app, state, code );
    }

    [TestCase( null, null, "client_secret_basic" )]
    [TestCase( "client_secret_basic,client_secret_post", null, "client_secret_basic" )]
    [TestCase( "client_secret_post,client_secret_basic", null, "client_secret_basic" )]
    [TestCase( "private_key_jwt,client_secret_post", null, "client_secret_post" )]
    [TestCase( null, "client_secret_post", "client_secret_post" )]
    [TestCase( "client_secret_basic,client_secret_post", "client_secret_post", "client_secret_post" )]
    public async Task the_client_authenticates_with_client_secret_basic_unless_the_provider_only_accepts_post_Async( string? announced,
                                                                                                                    string? configured,
                                                                                                                    string expected )
    {
        using var idp = new FakeIdentityProvider { AuthMethods = announced?.Split( ',' ) };
        await using var app = await AuthCenterApp.StartAsync( Configuration( idp, c =>
        {
            if( configured != null ) c["Local:AuthCenter:Oidc:Schemes:Test:TokenEndpointAuthMethod"] = configured;
        } ) );
        var r = await LoginAsync( app, idp );
        r.Success.ShouldBeTrue();
        idp.LastAuthMethod.ShouldBe( expected );
        idp.RedeemCount.ShouldBe( 1 );
    }

    // RFC 6749 section 2.3.1: the id and the secret are form-url-encoded before being joined with ':' and base64 encoded.
    [TestCase( "client_secret_basic" )]
    [TestCase( "client_secret_post" )]
    public async Task client_ids_and_secrets_with_special_characters_are_sent_as_specified_Async( string method )
    {
        const string id = "the:client id+é";
        const string secret = "s3cr:t %2B+ &=é/€";
        using var idp = new FakeIdentityProvider { ExpectedClientId = id, ExpectedClientSecret = secret, AuthMethods = [method] };
        await using var app = await AuthCenterApp.StartAsync( Configuration( idp, c =>
        {
            c["Local:AuthCenter:Oidc:Schemes:Test:ClientId"] = id;
            c["Local:AuthCenter:Oidc:Schemes:Test:ClientSecret"] = secret;
        } ) );
        var r = await LoginAsync( app, idp );
        idp.LastAuthMethod.ShouldBe( method );
        r.Success.ShouldBeTrue();
    }

    [Test]
    public async Task a_wrong_client_secret_cannot_redeem_the_code_Async()
    {
        using var idp = new FakeIdentityProvider { ExpectedClientSecret = "another-secret" };
        await using var app = await AuthCenterApp.StartAsync( Configuration( idp ) );
        using( TestHelper.Monitor.CollectTexts( out var texts ) )
        {
            var r = await LoginAsync( app, idp );
            r.Success.ShouldBeFalse();
            r.Token.ShouldBeNull();
            texts.ShouldContain( t => t.Contains( "answered 401" ) && t.Contains( "invalid_client" ) );
        }
        idp.RedeemCount.ShouldBe( 0 );
    }

    [Test]
    public async Task a_provider_that_accepts_no_client_secret_is_refused_at_the_start_Async()
    {
        using var idp = new FakeIdentityProvider { AuthMethods = ["private_key_jwt", "tls_client_auth"] };
        await using var app = await AuthCenterApp.StartAsync( Configuration( idp ) );
        using( TestHelper.Monitor.CollectTexts( out var texts ) )
        {
            (await StartAsync( app )).ShouldBeAssignableTo<ICrisResultError>();
            texts.ShouldContain( t => t.Contains( "accepts neither 'client_secret_basic' nor 'client_secret_post'" ) );
        }
        app.LocalCenter.PendingRemoteLogins.Count.ShouldBe( 0, "No pending login: the user is not sent to the provider." );
    }

    static async Task<ISessionResult> BindAsync( AuthCenterApp app, FakeIdentityProvider idp, string sub )
    {
        var start = (RedirectedUrl)(await StartAsync( app, bind: true )).ShouldNotBeNull();
        var (_, code, state) = idp.Authorize( start.Url, sub );
        return await CallbackAsync( app, state, code );
    }

    [Test]
    public async Task a_logged_in_user_binds_an_identity_to_its_account_Async()
    {
        using var idp = new FakeIdentityProvider();
        await using var app = await AuthCenterApp.StartAsync( Configuration( idp ) );
        (await app.LoginAsync( "Albert" )).Info.UnsafeActualActor.Level.ShouldBe( AuthLevel.Critical );
        var issued = app.Caller.Issued.Count;

        var r = await BindAsync( app, idp, "new-sub" );
        r.Success.ShouldBeTrue();
        r.UserMessages.ShouldHaveSingleItem().ResName.ShouldBe( "Authentication.IdentityBound" );
        r.Token.ShouldBeNull( "A binding issues no session." );
        app.Caller.Issued.Count.ShouldBe( issued );
        app.Caller.Current.Actor.ActorName.ShouldBe( "Albert", "The session is unchanged." );
        app.Services.Services.GetRequiredService<FakeOidcLoginProvider>().Bindings[("Test", "new-sub")].ShouldBe( 3712 );

        // Bound again: accepted, nothing changes.
        r = await BindAsync( app, idp, "new-sub" );
        r.Success.ShouldBeTrue();
        r.UserMessages.ShouldHaveSingleItem().ResName.ShouldBe( "Authentication.IdentityAlreadyBound" );

        // The identity now logs in.
        await app.ExecuteAsync( p => p.Create<ILogoutSessionCommand>() );
        (await LoginAsync( app, idp, "new-sub" )).Info.UnsafeActor.ActorName.ShouldBe( "Albert" );
    }

    [Test]
    public async Task an_identity_bound_to_another_user_is_not_bound_Async()
    {
        using var idp = new FakeIdentityProvider();
        await using var app = await AuthCenterApp.StartAsync( Configuration( idp ) );
        await app.LoginAsync( "Albert" );
        var r = await BindAsync( app, idp, "robert-sub" );
        r.Success.ShouldBeFalse();
        r.UserMessages.ShouldHaveSingleItem().ResName.ShouldBe( "Authentication.IdentityBoundToAnotherUser" );
        app.Services.Services.GetRequiredService<FakeOidcLoginProvider>().Bindings[("Test", "robert-sub")].ShouldBe( 3713 );
    }

    [Test]
    public async Task a_binding_requires_a_Critical_session_that_is_not_impersonated_Async()
    {
        using var idp = new FakeIdentityProvider();
        await using var app = await AuthCenterApp.StartAsync( Configuration( idp ), allowImpersonation: true );

        // Nobody is logged in.
        Errors( await StartAsync( app, bind: true ) ).ShouldContain( "This requires the Critical level." );
        app.LocalCenter.PendingRemoteLogins.Count.ShouldBe( 0 );

        // Impersonating.
        await app.LoginAsync( "Albert" );
        (await app.ExecuteSessionAsync( p => p.Create<IImpersonateCommand>( c => c.TargetActorName = "Robert" ) )).Success.ShouldBeTrue();
        Errors( await StartAsync( app, bind: true ) ).ShouldContain( "This is refused while impersonating." );
        app.LocalCenter.PendingRemoteLogins.Count.ShouldBe( 0 );

        // Not at the Critical level anymore (a refresh is Normal).
        (await app.ExecuteSessionAsync( p => p.Create<IClearImpersonationCommand>() )).Success.ShouldBeTrue();
        (await app.ExecuteSessionAsync( p => p.Create<IRefreshSessionCommand>() )).Info.UnsafeActualActor.Level.ShouldBe( AuthLevel.Normal );
        Errors( await StartAsync( app, bind: true ) ).ShouldContain( "This requires the Critical level." );
        app.LocalCenter.PendingRemoteLogins.Count.ShouldBe( 0 );
    }

    [Test]
    public async Task a_binding_requires_the_session_that_started_it_to_be_alive_Async()
    {
        using var idp = new FakeIdentityProvider();
        await using var app = await AuthCenterApp.StartAsync( Configuration( idp ) );
        await app.LoginAsync( "Albert" );
        var start = (RedirectedUrl)(await StartAsync( app, bind: true )).ShouldNotBeNull();
        var (_, code, state) = idp.Authorize( start.Url, "new-sub" );

        await app.ExecuteAsync( p => p.Create<ILogoutSessionCommand>() );
        var r = await CallbackAsync( app, state, code );
        r.Success.ShouldBeFalse();
        r.UserMessages.ShouldHaveSingleItem().ResName.ShouldBe( "Authentication.BindingSessionEnded" );
        app.Services.Services.GetRequiredService<FakeOidcLoginProvider>().Bindings.ContainsKey( ("Test", "new-sub") ).ShouldBeFalse();
    }
}

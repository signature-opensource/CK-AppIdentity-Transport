using CK.AppIdentity.Cris;
using CK.AppIdentity.KeyManagement;
using CK.AppIdentity.TransportLayer;
using CK.Core;
using CK.Testing;
using CK.Monitoring;
using CK.Testing.AppIdentity.TransportLayer;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using NUnit.Framework;
using Shouldly;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using static CK.Testing.MonitorTestHelper;

namespace CK.AppIdentity.AuthCenter.Tests;

[TestFixture]
public class AuthCenterFeatureTests
{
    // The installed sides: local (a local party can be the AuthCenter), remote (a local party can use a remote AuthCenter).
    static async Task<ApplicationIdentityService> StartAsync( Action<MutableConfigurationSection> configuration,
                                                              bool withOidc = false,
                                                              bool local = false,
                                                              bool remote = false,
                                                              ILoginProvider? loginProvider = null )
    {
        var c = AppIdentityConfiguration.Create( TestHelper.Monitor, configuration ).ShouldNotBeNull();
        var services = new ServiceCollection();
        services.AddSingleton( c );
        services.AddSingleton<ApplicationIdentityService>();
        services.AddSingleton<IDataProtectionProvider>( sp => FakeProtector.Fake );
        services.AddSingleton<DefaultCoreKeyStore>();
        services.AddSingleton<ICoreKeyStore>( sp => sp.GetRequiredService<DefaultCoreKeyStore>() );
        services.AddSingleton<KeyManagementFeatureDriver>();
        services.AddSingleton<IApplicationIdentityFeatureDriver>( sp => sp.GetRequiredService<KeyManagementFeatureDriver>() );
        if( local || withOidc )
        {
            services.AddSingleton<LocalAuthCenterFeatureDriver>();
            services.AddSingleton<IApplicationIdentityFeatureDriver>( sp => sp.GetRequiredService<LocalAuthCenterFeatureDriver>() );
            // The scheme families are options of the AuthCenter.
            services.AddPartyComponentOptions( withOidc
                                                ? [typeof( Password.AuthCenterPasswordOption ), typeof( Oidc.AuthCenterOidcOption )]
                                                : [typeof( Password.AuthCenterPasswordOption )] );
        }
        if( remote )
        {
            // The Poco directory is generated: no anchored AuthCenter here (see AnchoredAuthCenterTests).
            services.AddSingleton( sp => new RemoteAuthCenterFeatureDriver( sp.GetRequiredService<ApplicationIdentityService>(),
                                                                            sp.GetRequiredService<KeyManagementFeatureDriver>(),
                                                                            directory: null!,
                                                                            sender: null!,
                                                                            sp ) );
            services.AddSingleton<IApplicationIdentityFeatureDriver>( sp => sp.GetRequiredService<RemoteAuthCenterFeatureDriver>() );
        }
        if( withOidc )
        {
            services.AddSingleton<Oidc.AuthCenterOidcHttpClient>();
            if( loginProvider != null ) services.AddSingleton( loginProvider );
        }
        services.AddSingleton( CreateDirectoryWithoutChannel( services ) );
        var s = services.BuildServiceProvider().GetRequiredService<ApplicationIdentityService>();
        _ = ((IHostedService)s).StartAsync( default );
        try
        {
            await s.InitializationTask;
        }
        catch
        {
            await s.DisposeAsync();
            throw;
        }
        return s;
    }

    // The AuthCenterRemote feature requires the channel, that needs the generated code: these tests have none, the
    // requirement is removed (it is tested by RemoteAuthCenterTests).
    static PartyComponentDirectory CreateDirectoryWithoutChannel( IServiceCollection services )
    {
        var drivers = services.Select( d => d.ServiceType ).Where( t => t.IsClass && !t.IsAbstract && typeof( ApplicationIdentityFeatureDriver ).IsAssignableFrom( t ) );
        Type[] channel = [typeof( CrisChannelFeatureDriver ), typeof( TransportFeatureDriver )];
        var d = AppIdentityTestHelper.CreateComponentDirectory( drivers.Concat( channel ) );
        return PartyComponentDirectory.Create( d.Components.Where( c => !channel.Contains( c.ComponentType ) )
                                                           .Select( c => new PartyComponentInfo( c.ComponentType,
                                                                                                 c.Requires.Where( r => r != typeof( CrisChannelFeatureDriver ) ).ToArray(),
                                                                                                 c.Abstractions,
                                                                                                 c.FeatureName,
                                                                                                 c.OptOut,
                                                                                                 c.Side,
                                                                                                 c.Model,
                                                                                                 c.LocalOnly ) )
                                                           .ToList(),
                                               d.Components.SelectMany( c => c.Abstractions ).Where( d.IsMultipleAbstraction ).ToHashSet() );
    }

    // The setup runs in the agent loop (its own monitor): the logs are collected from the GrandOutput,
    // that dispatches them asynchronously.
    internal static async Task ShouldLogAsync( GrandOutputMemoryCollector logs, string fragment )
    {
        var all = new List<string>();
        for( int i = 0; i < 50; ++i )
        {
            all.AddRange( logs.ExtractCurrentTexts() );
            if( all.Any( t => t.Contains( fragment ) ) ) return;
            await Task.Delay( 20 );
        }
        Assert.Fail( $"Log containing '{fragment}' not found in:{Environment.NewLine}{string.Join( Environment.NewLine, all )}" );
    }

    static async Task StartMustFailAsync( string expectedError, Action<MutableConfigurationSection> configuration, bool local = false, bool remote = false )
    {
        using var logs = GrandOutput.Default.ShouldNotBeNull().CreateMemoryCollector( 200 );
        await Should.ThrowAsync<Exception>( () => StartAsync( c => { Strict( c ); configuration( c ); }, local: local, remote: remote ) );
        await ShouldLogAsync( logs, expectedError );
    }

    // Strict mode: a configuration problem fails the start (in the "#Dev" environment, it is a warning), with a store
    // that only the current user can write.
    internal static void Strict( MutableConfigurationSection c )
    {
        c["StrictConfigurationMode"] = "true";
        c["StoreRootPath"] = System.IO.Path.Combine( System.IO.Path.GetTempPath(), "CK-AppIdentity-AuthCenter-Tests-Strict" );
    }

    [Test]
    public async Task the_local_party_that_allows_the_feature_is_its_AuthCenter_Async()
    {
        await using var s = await StartAsync( c =>
        {
            c["FullName"] = "D/$App";
            c["Local:AuthCenter"] = "true";
            c["Defaults:AuthCenterRemote"] = "true";
            c["Remotes:Front1:PartyName"] = "Front1";
            c["Remotes:Front2:PartyName"] = "Front2";
            c["Remotes:NoAuth:AuthCenterRemote"] = "false";
        }, local: true );
        var f = s.GetFeature<CrisAuthCenter>().ShouldNotBeNull();
        f.IsAvailable.ShouldBeTrue();
        f.Owner.ShouldBeSameAs( s );
        f.AuthCenter.ShouldBeSameAs( s );
        // Its remotes that allow "AuthCenterRemote" share it.
        s.Remotes.Single( r => r.PartyName == "$Front1" ).GetFeature<ICrisAuthCenter>().ShouldBeSameAs( f );
        s.Remotes.Single( r => r.PartyName == "$Front2" ).GetFeature<ICrisAuthCenter>().ShouldBeSameAs( f );
        s.Remotes.Single( r => r.PartyName == "$NoAuth" ).GetFeature<ICrisAuthCenter>().ShouldBeNull();
    }

    [Test]
    public async Task the_AuthCenter_verifies_its_tokens_Async()
    {
        await using var s = await StartAsync( c =>
        {
            c["FullName"] = "D/$App";
            c["Local:AuthCenter"] = "true";
            c["Remotes:Front:AuthCenterRemote"] = "true";
        }, local: true );
        var keys = s.GetRequiredFeature<ILocalKeys>();
        var f = s.GetRequiredFeature<ICrisAuthCenter>();
        var data = "the-token"u8.ToArray();
        var expiration = DateTime.UtcNow.AddHours( 1 );

        var token = keys.Sign( ICrisAuthCenter.TokenPurpose, data, expiration );
        f.Verify( TestHelper.Monitor, data, token ).ShouldBeTrue();
        // The remotes share the feature: same verification.
        s.Remotes.Single().GetRequiredFeature<ICrisAuthCenter>().Verify( TestHelper.Monitor, data, token ).ShouldBeTrue();

        f.Verify( TestHelper.Monitor, "another-token"u8, token ).ShouldBeFalse( "Tampered data." );
        var other = keys.Sign( "Some.Other.Purpose", data, expiration );
        f.Verify( TestHelper.Monitor, data, other ).ShouldBeFalse( "Another signature of the AuthCenter is not a token." );
    }

    [Test]
    public async Task the_remote_that_allows_AuthCenterRemote_is_the_AuthCenter_of_a_local_party_that_is_not_Async()
    {
        await using var s = await StartAsync( c =>
        {
            c["FullName"] = "D/$Front";
            c["Remotes:Center:AuthCenterRemote"] = "true";
            c["Remotes:Other:PartyName"] = "Other";
        }, remote: true );
        var center = s.Remotes.Single( r => r.PartyName == "$Center" );
        var f = s.GetFeature<CrisAuthCenter>().ShouldNotBeNull();
        f.AuthCenter.ShouldBeSameAs( center );
        center.GetFeature<CrisAuthCenter>().ShouldBeSameAs( f );
        s.Remotes.Single( r => r.PartyName == "$Other" ).GetFeature<CrisAuthCenter>().ShouldBeNull();
        s.GetRequiredFeature<RemoteAuthCenter>().Center.ShouldBeSameAs( f );
    }

    [Test]
    public async Task each_local_party_that_allows_the_feature_is_its_own_AuthCenter_Async()
    {
        await using var s = await StartAsync( c =>
        {
            c["FullName"] = "D/$SaaS";
            c["Defaults:AuthCenter"] = "true";
            c["Defaults:AuthCenterRemote"] = "true";
            c["Tenants:Acme:FullName"] = "Acme/$Acme";
            c["Tenants:Acme:Remotes:AcmeBox:PartyName"] = "AcmeBox";
            c["Tenants:Opal:FullName"] = "Opal/$Opal";
            c["Tenants:Opal:Defaults:AuthCenter"] = "false";
            c["Tenants:Opal:Defaults:AuthCenterRemote"] = "false";
            c["Tenants:Opal:Remotes:OpalBox:PartyName"] = "OpalBox";
        }, local: true );
        s.GetFeature<CrisAuthCenter>().ShouldNotBeNull().AuthCenter.ShouldBeSameAs( s );

        var acme = s.TenantDomains.Single( d => d.PartyName == "$Acme" );
        var acmeCenter = acme.GetFeature<CrisAuthCenter>().ShouldNotBeNull();
        acmeCenter.AuthCenter.ShouldBeSameAs( acme );
        acme.Remotes.Single().GetFeature<CrisAuthCenter>().ShouldBeSameAs( acmeCenter );

        // Opal's "Defaults" disallow both names for its local party and its remotes: no AuthCenter.
        var opal = s.TenantDomains.Single( d => d.PartyName == "$Opal" );
        opal.GetFeature<CrisAuthCenter>().ShouldBeNull();
        opal.Remotes.Single().GetFeature<CrisAuthCenter>().ShouldBeNull();
    }

    [Test]
    public async Task without_AuthCenter_nor_AuthCenterRemote_there_is_no_authentication_Async()
    {
        await using var s = await StartAsync( c =>
        {
            c["FullName"] = "D/$Front";
            c["Remotes:Remote:PartyName"] = "Remote";
        }, local: true, remote: true );
        s.GetFeature<CrisAuthCenter>().ShouldBeNull();
        s.Remotes.Single().GetFeature<CrisAuthCenter>().ShouldBeNull();
    }

    [Test]
    public async Task without_its_side_package_the_feature_is_ignored_Async()
    {
        // Only the Remote side: the local party that allows "AuthCenter" cannot be it.
        await using( var s = await StartAsync( c =>
        {
            c["FullName"] = "D/$App";
            c["Local:AuthCenter"] = "true";
            c["Remotes:Front:AuthCenterRemote"] = "true";
        }, remote: true ) )
        {
            s.GetFeature<CrisAuthCenter>().ShouldBeNull();
        }
        // Only the Local side: the local party that doesn't declare "AuthCenter" cannot use its remote one.
        await using( var s = await StartAsync( c =>
        {
            c["FullName"] = "D/$Front";
            c["Remotes:Center:PartyName"] = "Center";
            c["Remotes:Center:AuthCenterRemote"] = "true";
        }, local: true ) )
        {
            s.GetFeature<CrisAuthCenter>().ShouldBeNull();
        }
    }

    [Test]
    public async Task configuration_errors_Async()
    {
        await StartMustFailAsync( "it can use only one remote that is the 'AuthCenter'", c =>
        {
            c["FullName"] = "D/$Front";
            c["Remotes:Remote1:AuthCenterRemote"] = "true";
            c["Remotes:Remote2:AuthCenterRemote"] = "true";
        }, remote: true );
        await StartMustFailAsync( "= 'Center': a feature is declared by true, false or its section.", c =>
        {
            c["FullName"] = "D/$App";
            c["Local:AuthCenter"] = "Center";
        }, local: true );
        await StartMustFailAsync( "\"AuthCenter\" is the key of the Local side of the feature 'AuthCenter', a remote declares \"AuthCenterRemote\"", c =>
        {
            c["FullName"] = "D/$Front";
            c["Remotes:Center:AuthCenterRemote"] = "true";
            c["Remotes:Center:AuthCenter:Session:ExpireTimeSpan"] = "01:00:00";
        }, remote: true );
        await StartMustFailAsync( "it has no 'KeyManagement' feature", c =>
        {
            c["FullName"] = "D/$Front";
            c["Remotes:Center:AuthCenterRemote"] = "true";
            c["Remotes:Center:KeyManagement"] = "false";
        }, remote: true );
        // The link says how the AuthCenter is used: its model (AuthCenterRemoteConfiguration) is read, any other key than
        // "Anchored" is unknown.
        await StartMustFailAsync( "Remotes:Center:AuthCenterRemote:Party", c =>
        {
            c["FullName"] = "D/$Front";
            c["Remotes:Center:AuthCenterRemote:Party"] = "D/$Center";
        }, remote: true );
        // The former designation of an anchored AuthCenter, in a "Local", is the key of the Remote side: an error.
        await StartMustFailAsync( "\"AuthCenterRemote\" is the key of the Remote side of the feature 'AuthCenter', a local party declares \"AuthCenter\"", c =>
        {
            c["FullName"] = "D/$Front";
            c["Remotes:Center:PartyName"] = "$Center";
            c["Local:AuthCenterRemote:Party"] = "D/$Center";
        }, remote: true );
        // A remote that declares "AuthCenter" (the key of a local party that is the feature) is an error.
        await StartMustFailAsync( "\"AuthCenter\" is the key of the Local side of the feature 'AuthCenter', a remote declares \"AuthCenterRemote\"", c =>
        {
            c["FullName"] = "D/$Front";
            c["Remotes:Center:AuthCenter"] = "true";
        }, local: true, remote: true );
        // A remote that inherits "AuthCenter" from a "Defaults" without declaring "AuthCenterRemote" is an error (its own
        // "AuthCenter": false switches it off, see RemoteAuthCenterTests).
        await StartMustFailAsync( "'D/$Center/#Dev' declares the 'AuthCenter' feature: 'AuthCenter' is declared in the \"Local\" of a local party that is the feature.", c =>
        {
            c["FullName"] = "D/$Front";
            c["Remotes:Center:PartyName"] = "$Center";
            c["Defaults:AuthCenter"] = "true";
        }, local: true, remote: true );
        await StartMustFailAsync( "0 when the scheme never elevates to the Critical level", c =>
        {
            c["FullName"] = "D/$App";
            c["Local:AuthCenter:Password:CriticalLifetime"] = "-00:01:00";
        }, local: true );
        await StartMustFailAsync( "the CriticalLifetime of the 'Basic' scheme (02:00:00) cannot exceed the SessionLifetime of the AuthCenter (01:00:00)", c =>
        {
            c["FullName"] = "D/$App";
            c["Local:AuthCenter:SessionLifetime"] = "01:00:00";
            c["Local:AuthCenter:Password:CriticalLifetime"] = "02:00:00";
        }, local: true );
        await StartMustFailAsync( "the TokenLifetime (02:00:00) cannot exceed the SessionLifetime (01:00:00)", c =>
        {
            c["FullName"] = "D/$App";
            c["Local:AuthCenter:SessionLifetime"] = "01:00:00";
            c["Local:AuthCenter:TokenLifetime"] = "02:00:00";
        }, local: true );
        // The lifetime of the Critical level is a setting of each scheme, not of the AuthCenter.
        await StartMustFailAsync( "CriticalLifetime", c =>
        {
            c["FullName"] = "D/$App";
            c["Local:AuthCenter:CriticalLifetime"] = "00:05:00";
        }, local: true );
    }

    [Test]
    public async Task dynamic_parties_of_an_AuthCenter_Async()
    {
        await using var s = await StartAsync( c =>
        {
            c["FullName"] = "D/$App";
            c["Defaults:AuthCenter"] = "true";
            c["Defaults:AuthCenterRemote"] = "true";
            c["Tenants:Acme:FullName"] = "Acme/$Acme";
            c["Tenants:Acme:Remotes:AcmeBox:PartyName"] = "AcmeBox";
        }, local: true );
        var f = s.GetFeature<CrisAuthCenter>().ShouldNotBeNull();

        // A remote added later receives the feature (the root's "Defaults" declare "AuthCenterRemote").
        var r = await s.AddRemoteAsync( TestHelper.Monitor, c => c["Late:PartyName"] = "Late" );
        r.ShouldNotBeNull().GetFeature<CrisAuthCenter>().ShouldBeSameAs( f );

        // The key of the Local side on a remote is an error.
        using( var logs = GrandOutput.Default.ShouldNotBeNull().CreateMemoryCollector( 200 ) )
        {
            (await s.AddRemoteAsync( TestHelper.Monitor, c => c["Usurper:AuthCenter"] = "true" )).ShouldBeNull();
            await ShouldLogAsync( logs, "\"AuthCenter\" is the key of the Local side of the feature 'AuthCenter', a remote declares \"AuthCenterRemote\"" );
        }

        // A tenant domain is its own AuthCenter (the root's "Defaults" declare "AuthCenter" and "AuthCenterRemote").
        var acme = s.TenantDomains.Single();
        var acmeCenter = acme.GetFeature<CrisAuthCenter>().ShouldNotBeNull();
        acmeCenter.ShouldNotBeSameAs( f );
        acmeCenter.AuthCenter.ShouldBeSameAs( acme );
        acme.Remotes.Single().GetFeature<CrisAuthCenter>().ShouldBeSameAs( acmeCenter );

        // A remote added later to the tenant domain receives its AuthCenter.
        var late = await acme.AddRemoteAsync( TestHelper.Monitor, c => c["AcmeLate:PartyName"] = "AcmeLate" );
        late.ShouldNotBeNull().GetFeature<CrisAuthCenter>().ShouldBeSameAs( acmeCenter );
    }

    [Test]
    public async Task dynamic_parties_of_a_remote_application_Async()
    {
        await using var s = await StartAsync( c =>
        {
            c["FullName"] = "D/$Front";
            c["Remotes:Center:AuthCenterRemote"] = "true";
            c["Tenants:Acme:FullName"] = "Acme/$Acme";
        }, remote: true );
        var f = s.GetFeature<CrisAuthCenter>().ShouldNotBeNull();

        // A remote added later cannot be a second AuthCenter.
        using( var logs = GrandOutput.Default.ShouldNotBeNull().CreateMemoryCollector( 200 ) )
        {
            (await s.AddRemoteAsync( TestHelper.Monitor, c => c["Usurper:AuthCenterRemote"] = "true" )).ShouldBeNull();
            await ShouldLogAsync( logs, "already uses the AuthCenter 'D/$Center/#Dev': a local party can use only one remote AuthCenter." );
        }

        // A tenant domain gets its AuthCenter when a remote of its own is added later (the one of the root is not its).
        var acme = s.TenantDomains.Single();
        acme.GetFeature<CrisAuthCenter>().ShouldBeNull();
        var center = await acme.AddRemoteAsync( TestHelper.Monitor, c =>
        {
            c["AcmeCenter:AuthCenterRemote"] = "true";
        } );
        center.ShouldNotBeNull();
        var acmeCenter = acme.GetFeature<CrisAuthCenter>().ShouldNotBeNull();
        acmeCenter.AuthCenter.ShouldBeSameAs( center );

        // When its AuthCenter is destroyed, the tenant domain has no more authentication: the feature fails closed.
        using( var logs = GrandOutput.Default.ShouldNotBeNull().CreateMemoryCollector( 200 ) )
        {
            await ((IRemoteParty)acmeCenter.AuthCenter).DestroyAsync();
            acmeCenter.IsAvailable.ShouldBeFalse();
            acmeCenter.Verify( TestHelper.Monitor, "the-token"u8, default ).ShouldBeFalse();
            await ShouldLogAsync( logs, "authentication is no more available for 'Acme/$Acme" );
        }
        f.IsAvailable.ShouldBeTrue();
    }

    [Test]
    public async Task a_remote_added_later_can_be_the_AuthCenter_Async()
    {
        await using var s = await StartAsync( c => c["FullName"] = "D/$Front", remote: true );
        s.GetFeature<CrisAuthCenter>().ShouldBeNull();
        var r = await s.AddRemoteAsync( TestHelper.Monitor, c => c["Late:AuthCenterRemote"] = "true" );
        var f = r.ShouldNotBeNull().GetFeature<CrisAuthCenter>().ShouldNotBeNull();
        f.AuthCenter.ShouldBeSameAs( r );
        s.GetFeature<CrisAuthCenter>().ShouldBeSameAs( f );
        s.GetRequiredFeature<RemoteAuthCenter>().Center.ShouldBeSameAs( f );
    }

    [Test]
    public async Task the_role_of_a_local_party_is_its_configuration_and_both_sides_coexist_Async()
    {
        await using var s = await StartAsync( c =>
        {
            c["FullName"] = "D/$App";
            // The root is the AuthCenter: its Peer uses it.
            c["Local:AuthCenter"] = "true";
            c["Remotes:Peer:AuthCenterRemote"] = "true";
            // The Acme tenant uses a remote AuthCenter.
            c["Tenants:Acme:FullName"] = "Acme/$Acme";
            c["Tenants:Acme:Remotes:AcmeCenter:AuthCenterRemote"] = "true";
        }, local: true, remote: true );
        var f = s.GetRequiredFeature<CrisAuthCenter>();
        f.AuthCenter.ShouldBeSameAs( s );
        s.GetRequiredFeature<LocalAuthCenter>().Center.ShouldBeSameAs( f );
        s.GetFeature<RemoteAuthCenter>().ShouldBeNull();
        s.Remotes.Single().GetFeature<CrisAuthCenter>().ShouldBeSameAs( f );

        var acme = s.TenantDomains.Single();
        acme.GetRequiredFeature<RemoteAuthCenter>().Center.AuthCenter.PartyName.ShouldBe( "$AcmeCenter" );
        acme.GetFeature<LocalAuthCenter>().ShouldBeNull();
    }

    static void OidcScheme( MutableConfigurationSection c, string prefix = "Local:" )
    {
        c[$"{prefix}AuthCenter:Oidc:Schemes:Test:Authority"] = "https://idp.example.com";
        c[$"{prefix}AuthCenter:Oidc:Schemes:Test:ClientId"] = "client";
        c[$"{prefix}AuthCenter:Oidc:Schemes:Test:ClientSecret"] = "secret";
        c[$"{prefix}AuthCenter:Oidc:Schemes:Test:Scopes"] = "openid";
    }

    [Test]
    public async Task a_scheme_family_section_requires_its_package_Async()
    {
        // Without the Oidc package, its section is an unknown key of the AuthCenter's model: a configured family must not
        // silently do nothing.
        await StartMustFailAsync( "Unknown key 'AppIdentity:Local:AuthCenter:Oidc'", c =>
        {
            c["FullName"] = "D/$App";
            c["Defaults:AuthCenter"] = "true";
            OidcScheme( c );
        }, local: true );

        // With the package, the family is a feature of the local party.
        await using var s = await StartAsync( c =>
        {
            c["FullName"] = "D/$App";
            c["Defaults:AuthCenter"] = "true";
            OidcScheme( c );
        }, withOidc: true );
        var center = s.GetRequiredFeature<LocalAuthCenter>();
        center.SchemeFamilies.ShouldHaveSingleItem().Schemes.ShouldBe( ["Oidc.Test"] );
        center.FindSchemeFamily( "oidc.test" ).ShouldBeOfType<Oidc.AuthCenterOidc>();
    }

    [Test]
    public async Task an_installed_family_is_opt_in_Async()
    {
        // The package is in the App: its family is off until the configuration of the AuthCenter declares it.
        await using var s = await StartAsync( c =>
        {
            c["FullName"] = "D/$App";
            c["Defaults:AuthCenter"] = "true";
        }, withOidc: true );
        s.GetRequiredFeature<LocalAuthCenter>().SchemeFamilies.ShouldBeEmpty();
    }

    [Test]
    public async Task a_family_declared_without_configuration_has_no_scheme_Async()
    {
        await using var s = await StartAsync( c =>
        {
            c["FullName"] = "D/$App";
            c["Defaults:AuthCenter:Oidc"] = "true";
        }, withOidc: true );
        var family = s.GetRequiredFeature<LocalAuthCenter>().SchemeFamilies.ShouldHaveSingleItem();
        family.ProviderName.ShouldBe( "Oidc" );
        family.Schemes.ShouldBeEmpty( "It still hides the 'Oidc' provider name in the scheme listing." );
    }

    // A login provider whose payload is not an IOidcLoginPayload.
    sealed class NotOidcLoginProvider : ILoginProvider
    {
        public IReadOnlyCollection<string> ProviderNames => ["Oidc"];

        public object CreatePayload( string scheme ) => new object();

        public ValueTask<ActorLoginResult> LoginAsync( IActivityMonitor monitor, string scheme, object payload, bool actualLogin = true ) => throw new NotSupportedException();
    }

    [TestCase( false, "There is no 'Oidc' login provider" )]
    [TestCase( true, "is not an IOidcLoginPayload (CK.AuthenticationInfo.Oidc)" )]
    public async Task an_Oidc_login_starts_only_when_it_can_be_completed_Async( bool withProvider, string message )
    {
        await using var s = await StartAsync( c =>
        {
            c["FullName"] = "D/$App";
            c["Defaults:AuthCenter"] = "true";
            OidcScheme( c );
        }, withOidc: true, loginProvider: withProvider ? new NotOidcLoginProvider() : null );
        var family = (IAuthCenterRemoteScheme)s.GetRequiredFeature<LocalAuthCenter>().FindSchemeFamily( "Oidc.Test" ).ShouldNotBeNull();
        // The check is done before the provider is contacted (its discovery document is never read here).
        var start = await family.StartAsync( TestHelper.Monitor, "Oidc.Test", "state", "https://app.example.com/.auth/oidc/callback", critical: false );
        start.Url.ShouldBeNull();
        start.Error.ShouldNotBeNull().ShouldContain( message );
    }

    [Test]
    public async Task a_scheme_family_is_an_option_of_the_AuthCenter_that_false_disables_Async()
    {
        await using var s = await StartAsync( c =>
        {
            c["FullName"] = "D/$App";
            c["Local:AuthCenter:Oidc"] = "false";
        }, withOidc: true );
        s.GetRequiredFeature<LocalAuthCenter>().SchemeFamilies.ShouldBeEmpty();
    }

    [Test]
    public async Task a_tenant_has_its_own_scheme_families_Async()
    {
        await using var s = await StartAsync( c =>
        {
            c["FullName"] = "D/$App";
            c["Defaults:AuthCenter"] = "true";
            OidcScheme( c );
            c["Tenants:Acme:FullName"] = "Acme/$Acme";
            OidcScheme( c, "Tenants:Acme:Local:" );
            c["Tenants:Acme:Local:AuthCenter:Oidc:Schemes:Other:Authority"] = "https://other-idp.example.com";
            c["Tenants:Acme:Local:AuthCenter:Oidc:Schemes:Other:ClientId"] = "client";
            c["Tenants:Acme:Local:AuthCenter:Oidc:Schemes:Other:ClientSecret"] = "secret";
            c["Tenants:Acme:Local:AuthCenter:Oidc:Schemes:Other:Scopes"] = "openid";
        }, withOidc: true );
        var rootFamily = s.GetRequiredFeature<LocalAuthCenter>().SchemeFamilies.ShouldHaveSingleItem();

        var acme = s.TenantDomains.Single();
        var acmeFamily = acme.GetRequiredFeature<LocalAuthCenter>().SchemeFamilies.ShouldHaveSingleItem();
        acmeFamily.ShouldNotBeSameAs( rootFamily );
        acmeFamily.Schemes.ShouldBe( ["Oidc.Test", "Oidc.Other"], ignoreOrder: true );
    }
}

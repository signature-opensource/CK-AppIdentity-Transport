using CK.AppIdentity.AuthCenter;
using CK.Core;
using CK.Setup;
using NUnit.Framework;
using Shouldly;
using System.Linq;
using static CK.Testing.MonitorTestHelper;

namespace CK.AppIdentity.AuthCenter.CKonf.Tests;

[TestFixture]
public class AuthCenterAnalyzerTests
{
    // The plugin is found by the host in the folder of the tests, as the configurator does.
    static CKonfDrawing Draw( string json )
    {
        var config = new EngineConfiguration();
        config.FirstBinPath.Path = TestHelper.BinFolder;
        config.FirstBinPath.DiscoverAssembliesFromPath = true;
        var assemblies = CK.TypeCache.AssemblyCache.Run( TestHelper.Monitor, config );
        assemblies.Success.ShouldBeTrue();
        var host = CKonfHost.Create( TestHelper.Monitor, assemblies );
        var engine = new EngineConfiguration();
        engine.FirstBinPath.Path = TestHelper.BinFolder;
        var app = host.CreateApp( TestHelper.Monitor, "$App", ImmutableConfigurationSection.CreateFromJson( "Apps", "$App", "{}" ), engine ).ShouldNotBeNull();
        var section = ImmutableConfigurationSection.CreateFromJson( "AppContexts:Auth3:App:AppIdentity:Local", "AuthCenter", json );
        var report = host.Analyze( TestHelper.Monitor, new CKonfSection( section, typeof( AuthCenterConfiguration ), null, app ) );
        report.Problems.ShouldBeEmpty();
        return report.Drawing.ShouldNotBeNull();
    }

    [Test]
    public void the_items_are_the_options_of_the_feature()
    {
        var d = Draw( """{ "SessionLifetime": "1.00:00:00", "Passkey": { "RpId": "localhost" }, "Password": "true", "Weak": "false" }""" );
        (d.Shape, d.Text).ShouldBe( (CKonfShape.Key, "AuthCenter") );
        d.Items.Select( i => (i.Text, i.Path) ).ShouldBe( [("Passkey", "AppContexts:Auth3:App:AppIdentity:Local:AuthCenter:Passkey"),
                                                          ("Password", "AppContexts:Auth3:App:AppIdentity:Local:AuthCenter:Password")], ignoreOrder: true );
        Draw( "{}" ).Items.ShouldBeEmpty();
    }
}

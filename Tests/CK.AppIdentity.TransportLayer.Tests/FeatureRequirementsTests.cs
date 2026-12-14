using CK.Core;
using CK.Monitoring;
using CK.Testing.AppIdentity.TransportLayer;
using NUnit.Framework;
using Shouldly;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using static CK.Testing.MonitorTestHelper;

namespace CK.AppIdentity.TransportLayer.Tests;

/// <summary>
/// Transport requires KeyManagement in the same party: "Protocol 0", that establishes a connection, signs with the keys.
/// The requirement is declared ([Requires]): the scope of the party is checked at start (and by the engine at build time),
/// instead of a Transport that silently doesn't work.
/// </summary>
[TestFixture]
public class FeatureRequirementsTests
{
    [Test]
    public async Task Transport_requires_KeyManagement_in_its_party_Async()
    {
        using var logs = GrandOutput.Default.ShouldNotBeNull().CreateMemoryCollector( 200 );
        await Should.ThrowAsync<Exception>( () => TestHelper.CreateApplicationServiceAsync( c =>
        {
            c["FullName"] = "Test/$NoKeys";
            c["Remotes:Other:Address"] = "tcp:localhost:1";
            c["Remotes:Other:KeyManagement"] = "false";
        } ) );
        await ShouldLogAsync( logs, "requires 'KeyManagementFeatureDriver'" );

        // Transport turned off with it: the remote is valid.
        await using var s = await TestHelper.CreateApplicationServiceAsync( c =>
        {
            c["FullName"] = "Test/$NoKeys";
            c["Remotes:Other:Address"] = "tcp:localhost:1";
            c["Remotes:Other:KeyManagement"] = "false";
            c["Remotes:Other:Transport"] = "false";
        } );
        s.Remotes.Single().GetFeature<TransportFeature>().ShouldBeNull();
    }

    // The setup runs in the agent loop (its own monitor): the logs are collected from the GrandOutput.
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
}

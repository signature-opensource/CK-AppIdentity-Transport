using CK.Core;
using CK.Monitoring;
using CK.Testing.AppIdentity.TransportLayer;
using Microsoft.Extensions.DependencyInjection;
using NUnit.Framework;
using Shouldly;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using static CK.Testing.MonitorTestHelper;

namespace CK.AppIdentity.BlobChannel.Tests;

/// <summary>
/// A channel requires Transport in the same party: without it, it can't send anything. The requirement is declared
/// ([Requires]): the scope of the party is checked at start, instead of a channel that is silently not set up.
/// </summary>
[TestFixture]
public class BlobChannelRequirementsTests
{
    static void AddBlobChannel( ServiceCollection services )
    {
        services.AddSingleton<BlobChannelFeatureDriver>();
        services.AddSingleton<IApplicationIdentityFeatureDriver>( sp => sp.GetRequiredService<BlobChannelFeatureDriver>() );
    }

    [Test]
    public async Task BlobChannel_requires_Transport_in_its_party_Async()
    {
        using var logs = GrandOutput.Default.ShouldNotBeNull().CreateMemoryCollector( 200 );
        await Should.ThrowAsync<Exception>( () => TestHelper.CreateApplicationServiceAsync( c =>
        {
            c["FullName"] = "Test/$NoTransport";
            c["Remotes:Other:Address"] = "tcp:localhost:1";
            c["Remotes:Other:Transport"] = "false";
            c["Remotes:Other:BlobChannel"] = "true";
        }, AddBlobChannel ) );
        await ShouldLogAsync( logs, "requires 'TransportFeatureDriver'" );

        // The channel turned off with it: the remote is valid.
        await using var s = await TestHelper.CreateApplicationServiceAsync( c =>
        {
            c["FullName"] = "Test/$NoTransport";
            c["Remotes:Other:Address"] = "tcp:localhost:1";
            c["Remotes:Other:Transport"] = "false";
        }, AddBlobChannel );
        s.Remotes.Single().GetFeature<BlobChannelFeature>().ShouldBeNull();
    }

    // The setup runs in the agent loop (its own monitor): the logs are collected from the GrandOutput.
    static async Task ShouldLogAsync( GrandOutputMemoryCollector logs, string fragment )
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

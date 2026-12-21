using CK.AppIdentity.KeyManagement;
using CK.AppIdentity.TransportLayer;
using CK.Core;
using CK.Cris;
using CK.Monitoring;
using CK.Setup;
using CK.Testing;
using CK.Testing.AppIdentity.TransportLayer;
using CK.Testing.Engine.AppIdentity.Cris;
using NUnit.Framework;
using Shouldly;
using System;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using static CK.Testing.MonitorTestHelper;

namespace CK.AppIdentity.Cris.Tests;

public class FrontierTests
{
    static readonly TimeSpan _timeout = TimeSpan.FromSeconds( 30 );

    const string Assembly = "CK.Testing.Engine.AppIdentity.Cris";
    internal const string WhoAmI = $"CK.Testing.Engine.AppIdentity.Cris.IWhoAmICommand, {Assembly}";
    const string SenderCommand = $"CK.Testing.Engine.AppIdentity.Cris.ISenderCommand, {Assembly}";
    const string ListenerCommand = $"CK.Testing.Engine.AppIdentity.Cris.IListenerCommand, {Assembly}";

    // The types of the "Test/$Listener" of the RunningApplication.
    static EngineConfiguration CreateListenerConfiguration( string app )
    {
        var configuration = TestHelper.CreateDefaultEngineConfiguration();
        configuration.FirstBinPath.Types.Add( typeof( ListenerHandler ),
                                              typeof( ISenderCommand ),
                                              typeof( IListenerCommand ),
                                              typeof( IListenerImmediateEvent ),
                                              typeof( IWhoAmICommand ),
                                              typeof( CrisExecutionHost ),
                                              typeof( ApplicationIdentityService ),
                                              typeof( AppIdentityConfiguration ),
                                              typeof( PartyComponentDirectory ),
                                              typeof( PartyComponentOptionDirectory ),
                                              typeof( MessageProtocolDirectoryService ),
                                              typeof( TransportFeatureDriver ),
                                              typeof( CrisChannelFeatureDriver ),
                                              typeof( AppIdentityDIContainerDefinition ),
                                              typeof( AuthenticationInfoDefaultProvider ),
                                              typeof( KeyManagementFeatureDriver ),
                                              typeof( DefaultCoreKeyStore ),
                                              typeof( TcpSocketTransportTypeService ),
                                              // The named frontiers ("Cris:Frontiers"): an App has it with its assembly.
                                              typeof( CrisConfiguration ) );
        SetApp( configuration, app );
        return configuration;
    }

    // Gives the App's configuration to the build and burns its Compile values (the frontiers), as the App builder does.
    internal static void SetApp( EngineConfiguration configuration, string app )
    {
        var node = JsonNode.Parse( app )!;
        configuration.EnsureAppContextConfiguration()["App"] = node;
        var compiled = configuration.FirstBinPath.CompiledValues;
        Burn( node["Cris"]?["Frontiers"], "Cris:Frontiers" );
        var appIdentity = node["AppIdentity"]!;
        Burn( appIdentity["Defaults"]?["CrisChannel"]?["Frontier"], "AppIdentity:Defaults:CrisChannel:Frontier" );
        if( appIdentity["Remotes"] is JsonObject remotes )
        {
            foreach( var (name, remote) in remotes )
            {
                Burn( remote?["CrisChannel"]?["Frontier"], $"AppIdentity:Remotes:{name}:CrisChannel:Frontier" );
            }
        }

        void Burn( JsonNode? n, string path )
        {
            switch( n )
            {
                case null: break;
                case JsonObject o: foreach( var (k, v) in o ) Burn( v, $"{path}:{k}" ); break;
                case JsonArray a: for( int i = 0; i < a.Count; ++i ) Burn( a[i], $"{path}:{i}" ); break;
                default: compiled[path] = n.GetValue<string>(); break;
            }
        }
    }

    [Test]
    public async Task the_frontiers_are_compiled_burnt_and_described_Async()
    {
        var configuration = CreateListenerConfiguration( $$"""
            {
              "Cris": { "Frontiers": { "Who": { "Types": "{{WhoAmI}}" } } },
              "AppIdentity": {
                "FullName": "Test/$Listener",
                "Defaults": { "CrisChannel": { "Frontier": { "Types": [ "AllExchangeable" ] } } },
                "Remotes": {
                  "Sender": { "CrisChannel": { "Frontier": { "Types": [ "Who" ] } } },
                  "Other": { "CrisChannel": { "Frontier": { "Types": ["*, {{Assembly}}"], "ExcludedTypes": ["{{SenderCommand}}"] } } },
                  "Third": { "Address": "tcp:127.0.0.1:1" }
                }
              }
            }
            """ );
        var r = await configuration.RunSuccessfullyAsync();

        // The run time reads the names of the filters, written next to the frontiers: a frontier is for the build only, it is
        // burnt absent (the named frontiers stay as written: nothing reads them at run time).
        var compiled = r.LoadMap().CompiledConfiguration.Values;
        compiled.Where( kv => kv.Key.StartsWith( "AppIdentity:" ) && kv.Value != null ).Select( kv => kv.Key ).Order()
                .ShouldBe( ["AppIdentity:Defaults:CrisChannel:Filter",
                            "AppIdentity:Remotes:Other:CrisChannel:Filter",
                            "AppIdentity:Remotes:Sender:CrisChannel:Filter"] );
        compiled["AppIdentity:Defaults:CrisChannel:Filter"].ShouldBe( "AllExchangeable" );
        compiled["AppIdentity:Remotes:Sender:CrisChannel:Filter"].ShouldBe( "Frontier:Who" );
        compiled["AppIdentity:Remotes:Other:CrisChannel:Filter"].ShouldBe( "Frontier:AppIdentity:Remotes:Other" );
        compiled.Keys.ShouldNotContain( k => k.StartsWith( "AppIdentity:" ) && k.Contains( ":Frontier:" ) );

        var section = r.FirstBinPath.Description.Find( "CrisChannel" ).ShouldNotBeNull();
        section.Title.ShouldBe( "The Cris channels" );
        var frontiers = section.Content["Frontiers"]!.AsArray();
        frontiers.Select( f => (string?)f!["Name"] ).ShouldBe( ["AllExchangeable", "Frontier:AppIdentity:Remotes:Other", "Frontier:Who"] );
        // The listener handles ISenderCommand and IWhoAmICommand.
        Accepted( frontiers[0]!, inside: true ).ShouldBe( ["CK.Testing.Engine.AppIdentity.Cris.ISenderCommand", "CK.Testing.Engine.AppIdentity.Cris.IWhoAmICommand"] );
        Accepted( frontiers[0]!, inside: false ).ShouldBe( ["CK.Testing.Engine.AppIdentity.Cris.ISenderCommand", "CK.Testing.Engine.AppIdentity.Cris.IWhoAmICommand"] );
        // The glob of the assembly but ISenderCommand.
        Accepted( frontiers[1]!, inside: false ).ShouldBe( ["CK.Testing.Engine.AppIdentity.Cris.IWhoAmICommand"] );
        Accepted( frontiers[2]!, inside: true ).ShouldBe( ["CK.Testing.Engine.AppIdentity.Cris.IWhoAmICommand"] );

        var remotes = section.Content["Remotes"]!.AsArray();
        remotes.Select( x => ((string?)x!["Remote"], (string?)x["Frontier"]) )
               .ShouldBe( [("AppIdentity:Remotes:Other", "Frontier:AppIdentity:Remotes:Other"),
                           ("AppIdentity:Remotes:Sender", "Frontier:Who"),
                           ("AppIdentity:Remotes:Third", "AllExchangeable")] );
        remotes.ShouldAllBe( x => (bool?)x!["InsideSystem"] == true );
        section.Markdown.ShouldContain( "| `Frontier:Who` | `CK.Testing.Engine.AppIdentity.Cris.IWhoAmICommand` | `CK.Testing.Engine.AppIdentity.Cris.IWhoAmICommand` |" );

        static string?[] Accepted( JsonNode frontier, bool inside ) => frontier[inside ? "AcceptedFromInside" : "AcceptedFromOutside"]!.AsArray().Select( n => (string?)n ).ToArray();
    }

    [Test]
    public async Task a_command_named_in_a_frontier_that_the_party_refuses_is_a_warning_Async()
    {
        // The listener doesn't handle IListenerCommand: the sender can't make it execute it.
        var configuration = CreateListenerConfiguration( $$"""
            {
              "AppIdentity": {
                "FullName": "Test/$Listener",
                "Remotes": { "Sender": { "CrisChannel": { "Frontier": { "Types": ["{{WhoAmI}}", "{{ListenerCommand}}"] } } } }
              }
            }
            """ );
        using( TestHelper.Monitor.CollectTexts( out var texts ) )
        {
            var r = await configuration.RunSuccessfullyAsync();
            texts.ShouldContain( t => t.Contains( $"names the command '{ListenerCommand}' but '" ) && t.Contains( "can't send it: the App doesn't handle it." ) );
            var remote = r.FirstBinPath.Description.Find( "CrisChannel" ).ShouldNotBeNull().Content["Remotes"]!.AsArray().ShouldHaveSingleItem()!;
            var refused = remote["Refused"]!.AsArray().ShouldHaveSingleItem()!;
            ((string?)refused["Command"]).ShouldBe( "CK.Testing.Engine.AppIdentity.Cris.IListenerCommand" );
            ((string?)refused["Reason"]).ShouldBe( "the App doesn't handle it" );
        }
    }

    [TestCase( "NoFrontier" )]
    [TestCase( "UnknownName" )]
    [TestCase( "UnknownType" )]
    public async Task an_invalid_or_missing_frontier_is_a_build_error_Async( string mode )
    {
        var frontier = mode switch
        {
            "NoFrontier" => "",
            "UnknownName" => """, "CrisChannel": { "Frontier": { "Types": "Nope" } }""",
            _ => """, "CrisChannel": { "Frontier": { "Types": "Acme.INope, Acme" } }"""
        };
        var configuration = CreateListenerConfiguration( $$"""
            { "AppIdentity": { "FullName": "Test/$Listener", "Remotes": { "Sender": { "Address": "tcp:127.0.0.1:1"{{frontier}} } } } }
            """ );
        using( TestHelper.Monitor.CollectTexts( out var texts ) )
        {
            (await configuration.RunAsync()).Status.ShouldBe( RunStatus.Failed );
            var expected = mode switch
            {
                "NoFrontier" => "App:AppIdentity:Remotes:Sender\" has the \"CrisChannel\" without a \"Frontier\"",
                "UnknownName" => "references the unknown frontier 'Nope'.",
                _ => "'Acme.INope, Acme' is not a Poco type of the App."
            };
            texts.ShouldContain( t => t.Contains( expected ) );
        }
    }

    static AppBuilderContext CreateContext( string appJson )
    {
        var engine = new EngineConfiguration();
        var section = ImmutableConfigurationSection.CreateFromJson( "ckonf:Apps", "Listener", appJson );
        var app = new AppConfiguration( "Listener", TestHelper.TestProjectFolder, TestHelper.TestProjectFolder, section, engine.FirstBinPath );
        app.ConfigurableTypes = [typeof( CrisChannelFeatureDriver ), typeof( TransportFeatureDriver )];
        return new AppBuilderContext( engine, [app] );
    }

    // Runs the contributors of the parties, of the named frontiers and of the channels, as the builder does.
    static bool Contribute( AppBuilderContext context )
    {
        var parties = new AppIdentityAppBuilderContributor();
        var cris = new Setup.Cris.CrisAppBuilderContributor();
        var channels = new CrisChannelAppBuilderContributor( parties, cris );
        return parties.Contribute( TestHelper.Monitor, context ) & cris.Contribute( TestHelper.Monitor, context ) & channels.Contribute( TestHelper.Monitor, context );
    }

    [TestCase( "Valid" )]
    [TestCase( "NoFrontier" )]
    [TestCase( "UnknownName" )]
    [TestCase( "InvalidDefaults" )]
    [TestCase( "NotAnObject" )]
    [TestCase( "WrittenFilter" )]
    public void the_frontiers_are_checked_when_the_App_builder_reads_the_configuration( string mode )
    {
        // The syntax and the names are checked at Save (the types need the build); a remote must have a frontier, a frontier
        // in a "Defaults" is checked even when the remotes have their own.
        var context = CreateContext( mode switch
        {
            "Valid" => $$"""
                {
                  "Cris": { "Frontiers": { "Who": { "Types": "{{WhoAmI}}" } } },
                  "AppIdentity": { "FullName": "Test/$Listener", "Defaults": { "CrisChannel": { "Frontier": { "Types": "AllExchangeable" } } },
                                   "Remotes": { "Sender": { "CrisChannel": { "Frontier": { "Types": "Who" } } }, "Other": {} } }
                }
                """,
            "NoFrontier" => """{ "AppIdentity": { "FullName": "Test/$Listener", "Remotes": { "Sender": {} } } }""",
            "UnknownName" => """{ "AppIdentity": { "FullName": "Test/$Listener", "Remotes": { "Sender": { "CrisChannel": { "Frontier": { "Types": "Who" } } } } } }""",
            "NotAnObject" => """{ "AppIdentity": { "FullName": "Test/$Listener", "Remotes": { "Sender": { "CrisChannel": { "Frontier": "AllExchangeable" } } } } }""",
            "WrittenFilter" => """{ "AppIdentity": { "FullName": "Test/$Listener", "Remotes": { "Sender": { "CrisChannel": { "Frontier": { "Types": "AllExchangeable" }, "Filter": "AllExchangeable" } } } } }""",
            _ => $$"""
                {
                  "AppIdentity": { "FullName": "Test/$Listener", "Defaults": { "CrisChannel": { "Frontier": { "Typo": [] } } },
                                   "Remotes": { "Sender": { "CrisChannel": { "Frontier": { "Types": "AllExchangeable" } } } } }
                }
                """
        } );
        using( TestHelper.Monitor.CollectTexts( out var texts ) )
        {
            Contribute( context ).ShouldBe( mode == "Valid" );
            var expected = mode switch
            {
                "Valid" => null,
                "NoFrontier" => "The remote \"ckonf:Apps:Listener:AppIdentity:Remotes:Sender\" has the \"CrisChannel\" without a \"Frontier\"",
                "UnknownName" => "references the unknown frontier 'Who'.",
                "NotAnObject" => "'ckonf:Apps:Listener:AppIdentity:Remotes:Sender:CrisChannel:Frontier' must be",
                "WrittenFilter" => "'ckonf:Apps:Listener:AppIdentity:Remotes:Sender:CrisChannel:Filter' is written by the build",
                _ => "'ckonf:Apps:Listener:AppIdentity:Defaults:CrisChannel:Frontier'"
            };
            if( expected != null ) texts.ShouldContain( t => t.Contains( expected ) );
        }
    }

    [Test]
    public async Task the_channel_reads_what_the_remote_sends_with_its_frontier_Async()
    {
        // The listener lets the sender in with IWhoAmICommand only.
        await using var listener = await RunningApplication.CreateWithAppConfigurationAsync( TestHelper.Monitor, false, c => SetApp( c, $$"""
            {
              "AppIdentity": {
                "FullName": "Test/$Listener",
                "Remotes": { "Sender": { "CrisChannel": { "Frontier": { "Types": ["{{WhoAmI}}"] } } } }
              }
            }
            """ ), null, typeof( AuthenticationInfo ) );
        listener.CrisChannel.FrontierName.ShouldBe( "Frontier:AppIdentity:Remotes:Sender" );
        await using var sender = await RunningApplication.CreateAsync( TestHelper.Monitor, true, null, null, typeof( AuthenticationInfo ) );
        sender.CrisChannel.FrontierName.ShouldBe( "AllExchangeable" );

        // The advertisement is what the frontier lets in (and what the listener handles).
        (await sender.CrisChannel.WaitForAcceptedCommandsAsync( _timeout )).ShouldBeTrue();
        sender.CrisChannel.AcceptedCommands.ShouldNotBeNull().ShouldBe( ["CK.Testing.Engine.AppIdentity.Cris.IWhoAmICommand"] );

        var who = sender.PocoDirectory.Create<IWhoAmICommand>();
        (await sender.CrisChannel.SendCommand( TestHelper.Monitor, who ).WithResult<string>().Result.WaitAsync( _timeout )).ShouldBe( "Test/$Sender/#Dev/" );

        // A command outside the frontier can't even be read.
        var sC = sender.PocoDirectory.Create<ISenderCommand>( c => c.Message = "Outside" );
        var executed = await sender.CrisChannel.SendCommand( TestHelper.Monitor, sC ).ExecutedCommand.WaitAsync( _timeout );
        executed.Result.ShouldBeAssignableTo<ICrisResultError>().ShouldNotBeNull().Errors.Single().Text.ShouldBe( "Unable to read the command." );
    }

    [TestCase( null, "has the \"CrisChannel\" without a \"Frontier\": its channel is not created." )]
    [TestCase( "Frontier:NotCompiled", "not a frontier compiled by the build, its channel is not created." )]
    public async Task a_remote_without_a_compiled_frontier_is_refused_at_run_time_Async( string? filter, string message )
    {
        // The setup runs in the agent loop (its own monitor): the logs are collected from the GrandOutput.
        using var logs = GrandOutput.Default.ShouldNotBeNull().CreateMemoryCollector( 200 );
        await Should.ThrowAsync<Exception>( () => RunningApplication.CreateAsync( TestHelper.Monitor, false, c => c["Defaults:CrisChannel:Filter"] = filter, null ) );
        var all = new System.Collections.Generic.List<string>();
        for( int i = 0; i < 50; ++i )
        {
            all.AddRange( logs.ExtractCurrentTexts() );
            if( all.Any( t => t.Contains( message ) ) ) return;
            await Task.Delay( 20 );
        }
        Assert.Fail( $"Log containing '{message}' not found in:{Environment.NewLine}{string.Join( Environment.NewLine, all )}" );
    }
}

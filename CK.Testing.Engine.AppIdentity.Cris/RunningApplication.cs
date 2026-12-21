using CK.AppIdentity;
using CK.AppIdentity.Cris;
using CK.AppIdentity.KeyManagement;
using CK.AppIdentity.TransportLayer;
using CK.Core;
using CK.Cris;
using CK.Setup;
using CK.Testing;
using CK.Testing.AppIdentity.TransportLayer;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Shouldly;
using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using static CK.Testing.MonitorTestHelper;

namespace CK.Testing.Engine.AppIdentity.Cris;

/// <summary>
/// Encapsulates what is required to create a Cris application that talks to another one.
/// </summary>
public sealed class RunningApplication : IAsyncDisposable
{
    /// <summary>
    /// The TCP port the "Test/$Listener" listens on and the "Test/$Sender" connects to.
    /// </summary>
    public const int Port = 37140;

    static int _creationCount;

    readonly AutomaticServices _s;
    readonly PocoDirectory _pocoDirectory;
    readonly ApplicationIdentityService _appIdentityService;
    readonly TransportManagerFeature _transport;
    readonly CrisChannelFeature? _channel;
    readonly bool _isSender;

    /// <summary>
    /// Gets the Poco directory.
    /// </summary>
    public PocoDirectory PocoDirectory => _pocoDirectory;

    /// <summary>
    /// Gets the root application identity service. It is started and its <see cref="ApplicationIdentityService.InitializationTask"/>
    /// has completed. It must not be disposed: calling this <see cref="DisposeAsync()"/> stops and dispose
    /// everything.
    /// </summary>
    public ApplicationIdentityService ApplicationIdentityService => _appIdentityService;

    /// <summary>
    /// Gets whether this application has been initialized as the "Test/$Sender".
    /// </summary>
    public bool IsSender => _isSender;

    /// <summary>
    /// Gets the transport feature.
    /// </summary>
    public TransportManagerFeature Transport => _transport;

    /// <summary>
    /// Gets the Cris channel.
    /// </summary>
    public CrisChannelFeature CrisChannel => _channel ?? throw new InvalidOperationException( "This application has no \"$Listener\" or \"$Sender\" remote (created without it, or its configuration renamed it)." );

    /// <summary>
    /// Gets the global, root, service provider: <see cref="CreateScopeServices"/> or <see cref="CreateAsyncScopeServices"/>
    /// should be used to obtain a short lived <see cref="IServiceScope"/> (otherwise scoped services
    /// will be resolved in this root service provider).
    /// </summary>
    public IServiceProvider Services => _s.Services;

    /// <summary>
    /// Creates a disposable scoped provider.
    /// </summary>
    /// <returns>The scoped services.</returns>
    public IServiceScope CreateScopeServices() => _s.Services.CreateScope();

    /// <summary>
    /// Creates an async disposable scoped provider.
    /// </summary>
    /// <returns>The scoped services.</returns>
    public AsyncServiceScope CreateAsyncScopeServices() => _s.Services.CreateAsyncScope();

    /// <summary>
    /// Dispose the root service provider.
    /// </summary>
    /// <returns>The awaitable.</returns>
    public ValueTask DisposeAsync() => _s.DisposeAsync();

    RunningApplication( AutomaticServices s, bool isSender )
    {
        _s = s;
        _isSender = isSender;
        _appIdentityService = s.Services.GetRequiredService<ApplicationIdentityService>();
        _transport = _appIdentityService.GetRequiredFeature<TransportManagerFeature>();
        _pocoDirectory = s.Services.GetRequiredService<PocoDirectory>();
        // A configuration may rename the remote (a chain of applications): the channel is then not available.
        _channel = _appIdentityService.Remotes.FirstOrDefault( r => r.PartyName == (isSender ? "$Listener" : "$Sender") )?.GetRequiredFeature<CrisChannelFeature>();
    }

    /// <summary>
    /// Creates a running sender or listener application.
    /// </summary>
    /// <param name="isSender">
    /// True to create a "Test/$Sender" application that initiate connections to a "Test/$Listener" remote.
    /// False for the opposite.
    /// </param>
    /// <param name="configuration">
    /// Optional configurator of the "AppIdentity" section (<see cref="AppIdentityConfiguration"/>), given to the generated
    /// code by the configuration of the startup services.
    /// This is called after the $Sender/$Listener configuration: anything can be changed.
    /// </param>
    /// <param name="configureServices">
    /// Optional services configuration. Calls after the default services initialization: services can be overridden as needed.
    /// </param>
    /// <param name="types">
    /// Types to register. Fills the <see cref="BinPathConfiguration.Types"/>.
    /// </param>
    /// <returns>A running application.</returns>
    public static Task<RunningApplication> CreateAsync( IActivityMonitor monitor,
                                                        bool isSender,
                                                        Action<MutableConfigurationSection>? configuration,
                                                        Action<IServiceCollection>? configureServices,
                                                        params Type[] types )
    {
        return CreateAsync( monitor, isSender, withRemote: true, configuration, configureServices, types );
    }

    /// <summary>
    /// Creates a running sender or listener application, with or without its built-in remote (the "Test/$Listener" of
    /// the sender, the "Test/$Sender" of the listener): without it, the configuration declares the remotes it needs (a
    /// remote cannot be removed from a configuration section). The <see cref="CrisChannel"/> is then unavailable.
    /// </summary>
    /// <param name="isSender">
    /// True to create a "Test/$Sender" application, false for a "Test/$Listener" one (that listens on <see cref="Port"/>).
    /// </param>
    /// <param name="withRemote">False to skip the built-in remote.</param>
    /// <param name="configuration">
    /// Optional configurator of the "AppIdentity" section (<see cref="AppIdentityConfiguration"/>), called after the
    /// default configuration: anything can be changed.
    /// </param>
    /// <param name="configureServices">
    /// Optional services configuration. Calls after the default services initialization: services can be overridden as needed.
    /// </param>
    /// <param name="types">
    /// Types to register. Fills the <see cref="BinPathConfiguration.Types"/>.
    /// </param>
    /// <returns>A running application.</returns>
    public static Task<RunningApplication> CreateAsync( IActivityMonitor monitor,
                                                        bool isSender,
                                                        bool withRemote,
                                                        Action<MutableConfigurationSection>? configuration,
                                                        Action<IServiceCollection>? configureServices,
                                                        params Type[] types )
    {
        return CreateCoreAsync( monitor, isSender, withRemote, null, configuration, configureServices, types );
    }

    /// <summary>
    /// Creates a running sender or listener application (with its built-in remote) whose build receives the configuration
    /// of its App, as the App builder gives it: its <c>"App"</c> section (<c>EnsureAppContextConfiguration()["App"]</c>)
    /// and the values that the App builder burns (the <see cref="BinPathConfiguration.CompiledValues"/>: the leaves of the
    /// Compile values that it writes). The build compiles them (the frontiers of the channels) and the run time reads the
    /// burnt values, as a host does (<see cref="ICKomposableMap.CompiledConfiguration"/>, added last).
    /// <para>
    /// The run time configuration is the one of <see cref="CreateAsync(IActivityMonitor, bool, Action{MutableConfigurationSection}?, Action{IServiceCollection}?, Type[])"/>:
    /// a Compile value never reaches it.
    /// </para>
    /// </summary>
    /// <param name="isSender">
    /// True to create a "Test/$Sender" application, false for a "Test/$Listener" one (that listens on <see cref="Port"/>).
    /// </param>
    /// <param name="engine">Configures the build: the configuration of the App and its burnt values.</param>
    /// <param name="configuration">
    /// Optional configurator of the "AppIdentity" section of the run time, called after the default configuration.
    /// </param>
    /// <param name="types">
    /// Types to register. Fills the <see cref="BinPathConfiguration.Types"/>.
    /// </param>
    /// <returns>A running application.</returns>
    public static Task<RunningApplication> CreateWithAppConfigurationAsync( IActivityMonitor monitor,
                                                                            bool isSender,
                                                                            Action<EngineConfiguration> engine,
                                                                            Action<MutableConfigurationSection>? configuration,
                                                                            params Type[] types )
    {
        Throw.CheckNotNullArgument( engine );
        return CreateCoreAsync( monitor, isSender, withRemote: true, engine, configuration, null, types );
    }

    static async Task<RunningApplication> CreateCoreAsync( IActivityMonitor monitor,
                                                           bool isSender,
                                                           bool withRemote,
                                                           Action<EngineConfiguration>? engine,
                                                           Action<MutableConfigurationSection>? configuration,
                                                           Action<IServiceCollection>? configureServices,
                                                           Type[] types )
    {
        var engineConfiguration = TestHelper.CreateDefaultEngineConfiguration();
        // Each application has its own folder: the generated assembly of a previous application of this
        // process is loaded and cannot be cleaned up. This also gives each application a fresh key store.
        var outputPath = TestHelper.TestProjectFolder.Combine( $"$StObjGen/{(isSender ? "Sender" : "Listener")}/{Interlocked.Increment( ref _creationCount )}" );
        TestHelper.CleanupFolder( outputPath );
        engineConfiguration.FirstBinPath.OutputPath = outputPath;
        engineConfiguration.FirstBinPath.GenerateSourceFiles = false;

        engineConfiguration.FirstBinPath.Types.Add( isSender ? typeof( SenderHandler ) : typeof( ListenerHandler ),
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
                                                    typeof( TcpSocketTransportTypeService ) );
        engineConfiguration.FirstBinPath.Types.Add( types );
        engine?.Invoke( engineConfiguration );

        EngineResult r = await engineConfiguration.RunSuccessfullyAsync();
        var map = r.LoadMap();
        // The generated code reads the "AppIdentity" configurable singleton from the configuration of the startup services.
        var c = new MutableConfigurationSection( "AppIdentity" );
        c["StoreRootPath"] = outputPath.AppendPart( "AppStore" );
        c["FullName"] = (isSender ? "Test/$Sender" : "Test/$Listener");
        // The remote, in the "Test" domain.
        var remote = isSender ? "Remotes:Listener" : "Remotes:Sender";
        // Both applications have a fresh key store: they trust each other on first contact.
        if( withRemote ) c[$"{remote}:KeyManagement:AutoTrustKey"] = "Once";
        // A dedicated port: the default 37120 one is used by other test assemblies that
        // can run concurrently.
        if( isSender )
        {
            if( withRemote ) c[$"{remote}:Address"] = $"tcp:127.0.0.1:{Port}";
        }
        else
        {
            c["Defaults:Transport:ListeningAddress:tcp"] = $"127.0.0.1:{Port}";
        }
        // The channel of a remote has a frontier (there is no implicit one): every exchangeable type, unless the
        // configuration restricts it. The run time reads the name of its filter, that the build writes.
        c["Defaults:CrisChannel:Filter"] = "AllExchangeable";
        configuration?.Invoke( c );
        var startup = new SimpleServiceContainer();
        // The values burnt by the build win over the other sources, as in a host.
        startup.Add( typeof( IConfiguration ), new ConfigurationBuilder().AddInMemoryCollection( c.AsEnumerable() )
                                                                          .AddInMemoryCollection( map.CompiledConfiguration.Values )
                                                                          .Build() );
        AutomaticServices services = map.CreateAutomaticServices( startupServices: startup, configureServices: services =>
        {
            services.AddSingleton( SystemClockTester.NoHeartBeat );
            services.AddSingleton<IDataProtectionProvider>( FakeProtector.Fake );
            configureServices?.Invoke( services );
        } );
        // Features (TransportManagerFeature, the remotes' CrisChannelFeature) only exist once the
        // service has been started and its initialization is done.
        var appIdentityService = services.Services.GetRequiredService<ApplicationIdentityService>();
        _ = ((IHostedService)appIdentityService).StartAsync( default );
        try
        {
            await appIdentityService.InitializationTask.ConfigureAwait( false );
        }
        catch
        {
            // A refused start (an invalid configuration): nothing must outlive the attempt.
            await services.DisposeAsync().ConfigureAwait( false );
            throw;
        }
        return new RunningApplication( services, isSender );
    }

    /// <summary>
    /// Creates a running "Test/$Listener" and then a running "Test/$Sender" that connects to it.
    /// <para>
    /// The listener is started first, so the sender's first connection attempt succeeds. The applications have no heart beat
    /// (<see cref="SystemClockTester.NoHeartBeat"/>): a failed connection attempt is never retried. A sender started before its
    /// listener races with it (the attempt fails if the listener isn't listening yet) and may never connect. A test that needs
    /// the sender first (what happens before the remote exists) gives the sender a heart beat: <see cref="WithHeartBeat"/>.
    /// </para>
    /// </summary>
    /// <param name="monitor">The monitor to use.</param>
    /// <param name="senderConfiguration">Optional configurator of the sender (see <see cref="CreateAsync"/>).</param>
    /// <param name="senderTypes">Types of the sender.</param>
    /// <param name="listenerConfiguration">Optional configurator of the listener (see <see cref="CreateAsync"/>).</param>
    /// <param name="listenerTypes">Types of the listener.</param>
    /// <param name="senderServices">Optional services configuration of the sender.</param>
    /// <param name="listenerServices">Optional services configuration of the listener.</param>
    /// <returns>The running pair.</returns>
    public static async Task<RunningApplicationPair> CreatePairAsync( IActivityMonitor monitor,
                                                                      Action<MutableConfigurationSection>? senderConfiguration = null,
                                                                      Type[]? senderTypes = null,
                                                                      Action<MutableConfigurationSection>? listenerConfiguration = null,
                                                                      Type[]? listenerTypes = null,
                                                                      Action<IServiceCollection>? senderServices = null,
                                                                      Action<IServiceCollection>? listenerServices = null )
    {
        var listener = await CreateAsync( monitor, false, listenerConfiguration, listenerServices, listenerTypes ?? [] ).ConfigureAwait( false );
        try
        {
            var sender = await CreateAsync( monitor, true, senderConfiguration, senderServices, senderTypes ?? [] ).ConfigureAwait( false );
            return new RunningApplicationPair( sender, listener );
        }
        catch
        {
            await listener.DisposeAsync().ConfigureAwait( false );
            throw;
        }
    }

    /// <summary>
    /// Gives an application a heart beat (a 100 ms period): its failed connection attempts are retried. This is required by
    /// a sender that is started before its listener (see <see cref="CreatePairAsync"/>).
    /// </summary>
    /// <param name="configureServices">Optional other services configuration.</param>
    /// <returns>The services configuration to give to <see cref="CreateAsync"/>.</returns>
    public static Action<IServiceCollection> WithHeartBeat( Action<IServiceCollection>? configureServices = null )
    {
        return services =>
        {
            configureServices?.Invoke( services );
            services.AddSingleton<ApplicationIdentityService.ISystemClock>( new SystemClockTester( 100 ) );
        };
    }

}

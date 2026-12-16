# CK.Testing.Engine.AppIdentity.Cris

Test helpers that run two real applications talking over the Cris channel of
[CK.AppIdentity.Cris](../CK.AppIdentity.Cris/README.md): a "Test/$Sender" that connects to a "Test/$Listener".

## Running the applications

`CreateCrisSenderApplicationAsync` and `CreateCrisListenerApplicationAsync` (extensions of `IMonitorTestHelper`, in the
`CK.Testing` namespace) create a started [`RunningApplication`](RunningApplication.cs):

- the CK engine runs for the application in its own output folder (`$StObjGen/Sender/{n}` or `$StObjGen/Listener/{n}`),
  with the transport, the key management, the Cris channel and the test commands below, plus the given types;
- the sender connects to the listener on `tcp:127.0.0.1:37140` (`RunningApplication.Port`), and both pin each other on
  first contact (`AutoTrustKey` is `Once`, and each application has a fresh key store);
- the clock has no heartbeat (`SystemClockTester.NoHeartBeat`) and the data protection is the `FakeProtector`
  (see [CK.Testing.AppIdentity.TransportLayer](../CK.Testing.AppIdentity.TransportLayer/README.md));
- the channels have a frontier (`"Defaults:CrisChannel:Frontier": "AllExchangeable"`): every exchangeable type;
- the values burnt by the build are added last to the configuration, as a host does
  (`ICKomposableMap.CompiledConfiguration`).

The `configuration` callback runs after this configuration and `configureServices` after these services: both can change
anything. A start that the application refuses (an invalid configuration) throws, and nothing outlives it.

`RunningApplication.CreateWithAppConfigurationAsync` gives the build the configuration of its App, as the App builder
does: the `engine` callback sets its `"App"` section (`EnsureAppContextConfiguration()["App"]`) and the values that the
App builder burns (`BinPathConfiguration.CompiledValues`). The build compiles them (the frontiers of the channels, see
[CK.AppIdentity.Cris.Engine](../CK.AppIdentity.Cris.Engine/README.md)) and the run time reads the burnt values. A `RunningApplication` exposes its `ApplicationIdentityService`, its `TransportManagerFeature` (`Transport`),
the `CrisChannel` to the other application, its `PocoDirectory` and `Services`; disposing it disposes everything.

### Start the listener first: `RunningApplication.CreatePairAsync`

Without a heartbeat, a failed connection attempt is **never retried**: the retry delays of the transport are heartbeat
ticks. So a sender started before its listener races with it. On Windows, its first attempt fails after about
2 seconds if the listener isn't listening yet, and the sender then never connects: its commands wait until their
timeout ("no remote ... accepts it"). `RunningApplication.CreatePairAsync` starts the listener and then the sender
(a `RunningApplicationPair`, that deconstructs into `(sender, listener)` and disposes both):

```csharp
await using var pair = await RunningApplication.CreatePairAsync( TestHelper.Monitor );
var (sender, listener) = pair;
```

A test that needs the sender first, to check what happens before the remote exists, gives the sender a heartbeat
(100 ms): `RunningApplication.CreateAsync( monitor, true, null, RunningApplication.WithHeartBeat() )`. Its failed attempts
are then retried until the listener is there.

## Test commands

| Type | |
|------|---|
| `ISenderCommand` | Sent by the sender. The `ListenerHandler` emits an `IListenerImmediateEvent` and answers "Listener received '...'". |
| `IListenerCommand` | Sent by the listener. The `SenderHandler` answers "Sender received '...'". |
| `IWhoAmICommand` | Answered by the listener with "{calling party full name}/{actor name}", as seen by the listener. |

# CK.AppIdentity.Cris.Engine

The engine of the Cris channels ([CK.AppIdentity.Cris](../CK.AppIdentity.Cris/README.md)): the frontiers of the remotes,
at build time. A frontier is a Compile value (`CrisChannelConfiguration.Frontier`): the build compiles it, the run time
reads the name of a filter and computes nothing.

It builds on three engines:
- [CK.AppIdentity.Engine](https://github.com/signature-opensource/CK-AppIdentity/blob/stable/CK.AppIdentity.Engine/README.md):
  the parties of each App (`PartySection`, `PartyConfigurationCheck`, the Compile views of their features);
- [CK.Cris.Engine](https://github.com/signature-opensource/CK-Cris/blob/stable/CK.Cris.Engine/README.md): the parser of
  the frontiers (`CrisFrontier`), the named frontiers (`CrisFrontiers`) and their compiler (`CrisFrontierCompiler`);
- [CK.Poco.Exchange.Engine](https://github.com/signature-opensource/CK-StObj/blob/stable/CK.Poco.Exchange.Engine/README.md):
  the run time filters of the serialization (`PocoSerializationLayer`).

## The checks at Save ("ckonf.jsonc")

[`CrisChannelAppBuilderContributor`](CrisChannelAppBuilderContributor.cs) takes the `AppIdentityAppBuilderContributor`
and the `CrisAppBuilderContributor` (constructor parameters: it runs after them) and reads the Compile views of the
parties (`AppIdentityAppBuilderContributor.DeclaredParty.CompileViews`) that have the channel (it is opt-out):

- every frontier written at a level of such a party (its `"CrisChannel"`, a "Defaults" above it, inside the App) parses
  and names "AllExchangeable", "None" or a named frontier of the App (`CrisFrontiers.CheckNames`);
- a remote (or a remote template) has a frontier: there is no implicit frontier;
- no level writes a `"Filter"`: the build writes it (a `[ConfigurationBuildOutput]`, that the reader refuses; see below).

So the errors show when the configurator saves. The types need the Poco type system: they are the engine's.

## The compilation ([`CrisChannelEngineAttributeImpl`](CrisChannelEngineAttributeImpl.cs))

In every App that contains the `CrisChannelFeatureDriver` and declares a party (for each instance of a fleet App), the
engine walks the parties that have the channel and their levels, as the App builder burns them:

- **every written frontier is compiled**: its type set (`CrisFrontierCompiler.TryCompile`) and the types of the channel's
  protocol (`ICrisCallEnvelope`, `IPartyRoutedCommand`, `ICrisCallResult`, `ICrisResultError`), registered as a run time
  filter (`PocoSerializationLayer.RegisterExchangeableRuntimeFilter`). A name is its own filter: "AllExchangeable" (the
  serialization layer has it), "None" (the protocol only), "Frontier:{Name}" for a named frontier. An inline frontier is
  "Frontier:{the path of the section that holds its CrisChannel}" ("Frontier:AppIdentity:Remotes:Worker"); a path has
  ':' and a name has none, so they never collide. A frontier is compiled once, whatever the number of remotes that
  share it.
- **the name of the filter is burnt next to the frontier**, in the `"Filter"` of its `"CrisChannel"`, and the frontier
  is burnt absent (`CompiledConfigurationBuilder.Replace` and `Add`): the run time reads `CrisChannelConfiguration.Filter`,
  through the "Defaults" above a remote.
- **a remote without a frontier is an error.**
- **a command named in the frontier of a remote that the party doesn't accept from it is a warning**: the App doesn't
  handle it, it is `[Private]`, or it is `[Internal]` and the remote is outside the System (a static remote whose domain
  or environment differ). The commands that come through a glob or a name are filtered out silently: the description
  shows what remains.
- **the description:** the `"CrisChannel"` section of the description of the App (`architecture.json` and
  `architecture.md`: "The Cris channels"):

```jsonc
{
  "Frontiers": [
    { "Name": "Frontier:Who", "AcceptedFromInside": [ "..." ], "AcceptedFromOutside": [ "..." ] }
  ],
  "Remotes": [
    { "Remote": "AppIdentity:Remotes:Sender", "Frontier": "Frontier:Who", "InsideSystem": true,
      "Refused": [ { "Command": "...", "Reason": "the App doesn't handle it" } ] }
  ]
}
```

The frontiers are ordered by name, the remotes by path (relative to the App). `"IsTemplate": true` marks a remote
template (its `"InsideSystem"` is unknown), `"Refused"` lists the commands named in its frontier that it can't send.
The accepted commands are the ones of the frontier that the rule of the channel accepts
(`CrisChannelFeature.IsAcceptedFromRemote`).

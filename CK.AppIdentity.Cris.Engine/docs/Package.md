The engine of the Cris channels (CK.AppIdentity.Cris): it compiles the frontiers of the remotes into run time filters and burns their names next to them ("CrisChannel:Filter").

`CrisChannelAppBuilderContributor` checks the frontiers when the App builder reads the "ckonf.jsonc" (their syntax, the
named frontiers, a frontier for every remote, no "Filter" written by hand). The engine of `CrisChannelFeatureDriver` compiles each frontier with the
types of the App, registers it as a run time filter of the serialization, burns its name next to it, warns about the
commands that a frontier names and that the party refuses, and describes the frontiers in the "CrisChannel" section of
the description of the App.

See the [README](https://github.com/signature-opensource/CK-AppIdentity-Transport/blob/stable/CK.AppIdentity.Cris.Engine/README.md).

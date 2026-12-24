# CK-AppIdentity-Transport

Communication between the parties modeled by [CK-AppIdentity](https://github.com/signature-opensource/CK-AppIdentity/tree/stable):
parties find each other, authenticate each other with pinned keys, and exchange messages over a pluggable transport.

| Project | Description |
|---------|-------------|
| [CK.AppIdentity.KeyManagement](CK.AppIdentity.KeyManagement/README.md) | The identity keys of the parties: key event logs, pinned remotes, operational credentials and application signatures. |
| [CK.AppIdentity.KeyManagement.Cng](CK.AppIdentity.KeyManagement.Cng/README.md) | A key store that keeps the identity keys in a Windows CNG provider (TPM, HSM, smart card). |
| [CK.AppIdentity.TransportLayer](CK.AppIdentity.TransportLayer/README.md) | The transport: listeners, connections, the authenticating "0 Protocol" handshake, per-frame integrity and the channels. |
| [CK.AppIdentity.Transport.MutualTls](CK.AppIdentity.Transport.MutualTls/README.md) | The `mtls:` transport: the same handshake inside a mutually authenticated TLS channel. |
| [CK.AppIdentity.BlobChannel](CK.AppIdentity.BlobChannel/README.md) | A minimal channel that carries opaque `byte[]` between two parties. |
| [CK.AppIdentity.Cris](CK.AppIdentity.Cris/README.md) | A channel that carries Cris commands and their results between parties, and the location-transparent dispatch over it. |
| [CK.AppIdentity.Cris.Engine](CK.AppIdentity.Cris.Engine/README.md) | The engine of the Cris channels: the frontiers of the remotes, compiled at build time. |
| [CK.AppIdentity.Cris.Authentication](CK.AppIdentity.Cris.Authentication/README.md) | The identity of the users across the Cris channels: vouched for by the caller party, or proved. |
| [CK.IO.AppIdentity.Enlistment](CK.IO.AppIdentity.Enlistment/README.md) | The commands of the enlistment of a party: its approval on the approval page, and the signed statement sent down to the holder of the pending approval. |
| [CK.AppIdentity.Enlistment](CK.AppIdentity.Enlistment/README.md) | The approval of a pending party: signed by the host of the approval page, checked and applied by the holder. |
| [CK.AppIdentity.AuthCenter.Enlistment](CK.AppIdentity.AuthCenter.Enlistment/README.md) | The Authentication Center in the enlistment: the countersignature of the approvals, the pin grant of a "both approval", the authenticated approval page. |
| [CK.IO.AppIdentity.Tenants](CK.IO.AppIdentity.Tenants/ITenantCommands.cs) | The commands of the run-time tenant domains: list the holders, list, create, move and remove the instances of their Opened tenant templates. |
| [CK.AppIdentity.Tenants](CK.AppIdentity.Tenants/README.md) | The run-time tenant domains managed by an operator: the handlers of the tenant commands, the discovery of the applications that hold tenant templates through the hub of the System. |
| [CK.AppIdentity.CKey](CK.AppIdentity.CKey/README.md) | CKey: the local user interface of the AppIdentity store of a running party (a named pipe), and the `ckey` tool it ships (CK.AppIdentity.CKey.Tool). |
| [CK.AppIdentity.AuthCenter](CK.AppIdentity.AuthCenter/README.md) | The "AuthCenter" feature core: the Authentication Center of each local party and the reading of its tokens. |
| [CK.AppIdentity.Cris.AuthCenter](CK.AppIdentity.Cris.AuthCenter/README.md) | **Deprecated**: renamed CK.AppIdentity.AuthCenter. |
| [CK.AppIdentity.AuthCenter.Local](CK.AppIdentity.AuthCenter.Local/README.md) | This application is the Authentication Center: settings, sessions, token signing, the session operations. |
| [CK.AppIdentity.AuthCenter.CKonf](CK.AppIdentity.AuthCenter.CKonf/README.md) | The configurator's plugin of the Authentication Center: it draws the parties that are one. |
| [CK.AppIdentity.AuthCenter.Remote](CK.AppIdentity.AuthCenter.Remote/README.md) | This application is a remote of an Authentication Center: its endpoints execute the session commands, the AuthCenter their operations. |
| [CK.AppIdentity.AuthCenter.Oidc](CK.AppIdentity.AuthCenter.Oidc/README.md) | The OpenID Connect logins of a local Authentication Center. |
| [CK.AppIdentity.AuthCenter.Passkey](CK.AppIdentity.AuthCenter.Passkey/README.md) | The passkey (WebAuthn) logins of a local Authentication Center. |
| [CK.AppIdentity.AuthCenter.Password](CK.AppIdentity.AuthCenter.Password/README.md) | The "Password" option of a local Authentication Center: the "Basic" scheme family (the provider is the backend's). |
| [CK.AppIdentity.AuthCenter.Weak](CK.AppIdentity.AuthCenter.Weak/README.md) | The "Weak" option of a local Authentication Center: the "Weak" scheme family (the provider is the backend's). |
| [CK.IO.AuthCenter](CK.IO.AuthCenter/README.md) | The relay protocol between the fronts and their Authentication Center. |
| [CK.DB.AppIdentity](CK.DB.AppIdentity/README.md) | The PartyActor: a CK-DB actor that represents a party. |
| [CK.Testing.AppIdentity.TransportLayer](CK.Testing.AppIdentity.TransportLayer/README.md) | Test helpers for the transport layer, including an adversarial peer. |
| [CK.Testing.Engine.AppIdentity.Cris](CK.Testing.Engine.AppIdentity.Cris/README.md) | Test helpers that run two applications talking over a Cris channel. |
| [CK.Testing.AppIdentity.Cris](CK.Testing.AppIdentity.Cris/README.md) | **Deprecated**: replaced by CK.Testing.Engine.AppIdentity.Cris. |
| [CK.Testing.Engine.AppIdentity.AuthCenter](CK.Testing.Engine.AppIdentity.AuthCenter/README.md) | Test helpers for an application that is its own Authentication Center and its HTTP front. |

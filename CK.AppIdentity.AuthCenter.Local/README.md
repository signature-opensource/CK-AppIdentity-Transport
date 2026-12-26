# CK.AppIdentity.AuthCenter.Local

The Local side of the [AuthCenter feature](../CK.AppIdentity.AuthCenter/README.md): **a local party is its own
Authentication Center** (the root or a tenant domain). Its
[`LocalAuthCenterFeatureDriver`](LocalAuthCenterFeatureDriver.cs) adds a [`LocalAuthCenter`](LocalAuthCenter.cs) to every
local party that declares `"AuthCenter"` (in its `"Local"`, or in a `"Defaults"` above it): this local party is its own
Authentication Center, and its remotes that declare `"AuthCenterRemote"` use it. A local party that doesn't declare it is
ignored: CK.AppIdentity.AuthCenter.Remote handles it, and the two packages can be referenced by the same application.

```jsonc
"AppIdentity": {
  "FullName": "Acme/$Center",
  "Local": {
    // The application is the Authentication Center: its settings (below) declare the feature.
    "AuthCenter": { "TokenLifetime": "00:05:00" }
  },
  "Remotes": {
    "Defaults": { "AuthCenterRemote": true },    // All its remotes.
    "Front": {}
  }
}
```

The `LocalAuthCenter` holds the settings, the sessions and the signing of the tokens. A remote Authentication Center has
its own settings: an `"AuthCenter"` key on a remote is a configuration error.

## Settings ([`AuthCenterOptions`](AuthCenterOptions.cs))

The configuration model of the feature, `AuthCenterConfiguration` (static): the `"AuthCenter"` section of the local
party, key by key with the `"Defaults"` above it. Its other keys are its options; any other key is an error (the model is
closed). The checks: positive lifetimes, and the `TokenLifetime` not above the `SessionLifetime`.

| Key | Default | |
|---|---|---|
| `SessionLifetime` | 1 day | The `Expires` of a login. The session slides: each refresh moves its end `SessionLifetime` later. |
| `TokenLifetime` | 10 minutes | The lifetime of a token (at most the session's). |

**The lifetime of the `Critical` level is a setting of each scheme**, in the section of its option: `Password:CriticalLifetime`,
`Passkey:CriticalLifetime`, `Oidc:Schemes:<name>:CriticalLifetime`. It is 5 minutes by default, `00:00:00` when the scheme
never elevates to `Critical`, and at most the `SessionLifetime` (otherwise the application doesn't start). A weak login is
never `Critical`: "Weak" has no such setting.

```jsonc
"AuthCenter": {
  "SessionLifetime": "12:00:00",
  "Password": { "CriticalLifetime": "00:02:00" },    // "Password": true keeps the 5 minutes.
  "Weak": true
}
```

### The Critical level is a fresh proof

A login is at the `Critical` level when its provider says so (a user, not a weak actor) **and** the authentication of the
user is recent: the `Critical` level lasts the scheme's `CriticalLifetime` after the actual authentication, not after the
login. The direct schemes (Basic, Passkey) verify the credentials: the authentication is now. A remote scheme gives the
time of the authentication at its provider (`RemoteLoginCompletion.AuthenticationTime`: the `auth_time` of an OpenID
Connect identity token): a single sign-on login with an old provider session, or a provider that doesn't tell this time,
is at the `Normal` level. A login started with `IStartLoginCommand.Critical` asks the provider to authenticate the user
again (`IAuthCenterRemoteScheme.StartAsync`'s `critical` parameter).

## Sessions ([`AuthCenterSessionStore`](AuthCenterSessionStore.cs))

The sessions are in the `LocalFileStore` of the local party: `AuthCenter/Sessions/{ActualActorId}/{SessionId}`, so all
the sessions of an actor are in one folder. A session holds the **hashes** of the endpoint secrets, never the secrets.
The session identifiers are random (16 bytes, base64url) and checked before being used as file names.

**The session party.** A session stores the full name of the party that opened it: the caller party of the login (the
remote that relays it), this Authentication Center's party for its own endpoints. The endpoint's secrets (its cookies)
belong to the origin of that party: a session operation (refresh, logout, impersonation...) presented through another
party is refused (a `SecurityCritical` warning), before its secrets are compared. When its secrets match, they have
been stolen: the session is revoked by the operations that revoke on a mismatch. When they don't, the session is kept:
the session key is in every token, a party that saw a token can't end the session with it. The session party is in the
tokens of the session.

**Rotation and reuse detection.** Every refresh, impersonation and end of impersonation rotates the secrets. A proof
presented through the session party that matches neither the current secrets nor (below) the previous ones **revokes
the session**: two parties hold the same cookies.

**The grace window** (1 minute, `AuthCenterSession.RefreshGraceWindow`): the answer of a rotation can be lost (a dropped connection, a remote's dispatch
that timed out while the Authentication Center completed). The caller then still has the previous secrets. They are
accepted **once**, within the window after the rotation, by the operations that rotate again (refresh, impersonation, end
of impersonation) and by the logout; the rotation then clears them. An operation that doesn't rotate (the Critical-session
check of a passkey registration) refuses them without revoking. If someone else used them (a thief within the window),
the legitimate caller's secrets become orphaned and its next refresh revokes the session: the reuse detection is delayed,
not lost. The session file keeps the previous hashes and the rotation time.

**One operation at a time per session:** reading the session, checking the proof, rotating and saving are serialized per
session in the Authentication Center (`AuthCenterSessionStore.LockAsync`): two concurrent rotations cannot both match.

## The session operations ([`AuthCenterOperationHandlers`](AuthCenterOperationHandlers.cs))

The session commands (CK.IO.Authentication) are executed by the endpoint that receives them, with the endpoint packages
of CK-Cris (CK.Cris.Authentication and its per-scheme packages: the login commands are handled there). What needs the
Authentication Center's state is an `[Internal]` **operation command** that the endpoint executes: handled here, locally
when the endpoint is in this application, dispatched to it from a remote (see
[CK.AppIdentity.Cris](../CK.AppIdentity.Cris/README.md)). An operation carries what the endpoint presented and prepared
(the presented proof, the hashes of the next secrets): it is handled with an [`OperationSessionEndpoint`](OperationSessionEndpoint.cs)
built from its data, so the logic is the same wherever it comes from, and its result (`ISessionOperationResult`) tells
the endpoint what to issue or clear.

**Opening a session** ([`AuthCenterSessionIssuer`](AuthCenterSessionIssuer.cs)): `IOpenSessionOperationCommand` carries
the login scheme and the payload of its login provider (the login command itself: it is data, never executed). The
issuer runs the login sequence (the `ILoginProvider` of the scheme, the `ILoginValidator`s, the account creation or
binding of an unregistered user), then stores the session, issues the endpoint's secrets and returns the signed token.
The remote login completion and the passkey login use it too.

## The other session operations ([`AuthCenterSessionService`](AuthCenterSessionService.cs))

They carry nothing but the presented proof: they act on **the current session**. The session key
(`"{ActualActorId}.{SessionId}"`, given to `IAuthenticationSessionEndpoint.Issue`) finds it, and the proof must match
**exactly**: the key and both secret hashes (compared in constant time). The key is not a secret.

| Operation | |
|---|---|
| `IRefreshSessionOperationCommand` | Reads the actors again (a disabled or removed actor cannot refresh), at most at `Normal` level (the `Critical` level requires a login), slides the session (it ends `SessionLifetime` after the refresh), rotates the secrets and issues a new token. The impersonation is kept. |
| `ILogoutSessionOperationCommand` | Deletes the session (only when the proof matches: a key alone deletes nothing) and clears the endpoint secrets. |
| `IImpersonateOperationCommand` | Requires the `Critical` level and an `IImpersonationService` that allows it (refused by default). Impersonating oneself is refused. From a remote, the `Critical` level requires the user's proof (see below). |
| `IClearImpersonationOperationCommand` | Always possible: it can only lower the privileges. |

`IGetLoginSchemesQCommand` ([`AuthCenterCommandHandlers`](AuthCenterCommandHandlers.cs)) is not an operation: it
answers the provider names of the login providers; the provider of a scheme family appears as the schemes of its family
("Oidc" as its configured `Oidc.<Suffix>` schemes). Each `ILoginSchemeInfo` has the scheme's critical lifetime: zero
for the "Weak" scheme (its actors are weak) and for a scheme configured with `00:00:00`.

**A replayed secret revokes the session.** The secrets rotate at each refresh, so a refresh secret is used once: the
right key with other secrets means that the secrets have been stolen (or that two copies of the caller compete). The
session is deleted and the endpoint secrets are cleared. The legitimate caller then has to log in again.

**The purge of the expired sessions** runs every hour (`LocalAuthCenter.PurgePeriod`, from the first heartbeat) in the
background, never on the agent loop. No setting: every save writes the session file and a session never ends later
than `SessionLifetime` after it, so the files written before "now - SessionLifetime" are the candidates, and their
end is checked before they are deleted. An expired session that is presented is also deleted at once.

## Scheme families ([`IAuthCenterScheme`](IAuthCenterScheme.cs))

This package knows no login technology: the login providers (`ILoginProvider`) do, and each family of schemes is a
package of its own ("Package First": a simple application references little). For concrete families
built on this package, see [CK.AppIdentity.AuthCenter.Oidc](../CK.AppIdentity.AuthCenter.Oidc/README.md) for
the "Oidc.&lt;Suffix&gt;" schemes, [CK.AppIdentity.AuthCenter.Passkey](../CK.AppIdentity.AuthCenter.Passkey/README.md)
for the "Passkey" one, [CK.AppIdentity.AuthCenter.Password](../CK.AppIdentity.AuthCenter.Password/README.md) for "Basic" (the
"Password" option) and [CK.AppIdentity.AuthCenter.Weak](../CK.AppIdentity.AuthCenter.Weak/README.md) for "Weak".
`AuthCenterSessionService.GetCriticalSessionAsync` (a Critical, not impersonated session) is public for the families that
handle their own commands, and so is `AuthCenterResults`, from the core
[CK.AppIdentity.AuthCenter](../CK.AppIdentity.AuthCenter/README.md).

- **A family is an option of the AuthCenter:** an [`IAuthCenterSchemeFamilyOption`](IAuthCenterSchemeFamilyOption.cs),
  that is an `IPartyComponentOption<LocalAuthCenterFeatureDriver>` declared by a `[PartyFeatureOption( "Oidc", ... )]`.
  Its section is the sub-section of its name (`"AuthCenter:Oidc"`), read by its constructor (an invalid one fails the
  setup of the party); a family is opt-in: its section or `"Oidc": true` enables it. **A key that is not an option of an
  installed package is an unknown key of the AuthCenter's model: an error** (a configured family that silently does
  nothing is a misconfiguration).
- **A family is a feature of the local party** of its Authentication Center (`LocalAuthCenter.SchemeFamilies`,
  `FindSchemeFamily`): the `LocalAuthCenterFeatureDriver` creates it from its option (`CreateFamily`) for every local
  Authentication Center (the root and every tenant, dynamic ones included).
- **It drives a login provider** (`ProviderName`): the scheme listing shows the family's `Schemes` instead of the
  provider name.
- **A scheme is available only through an enabled family** and its registered provider: the listing shows the schemes of
  the enabled families whose provider is registered, the login of any other scheme is refused
  (`"Authentication.UnknownScheme"`). So a party without `"Password"` (or with `"Password": false`) has no password login, and an
  application that references a provider without its family has no such login. The family doesn't bring its provider:
  the provider is the backend's (a database package, or any other).
- **The account creation is the family's decision** (`AllowsAccountCreation`): the opener calls the optional
  `IAutoCreateAccountService` only for a scheme whose family allows it. No family does by default (Basic, Weak and
  Passkey never do).
- **The lifetime of the `Critical` level is the family's** (`GetCriticalLifetime`): a setting of each of its schemes, 0 when
  the scheme never elevates. Above the `SessionLifetime`, the setup of the party fails.

## Remote logins ([`AuthCenterOperationHandlers`](AuthCenterOperationHandlers.cs), [`IAuthCenterRemoteScheme`](IAuthCenterRemoteScheme.cs))

The endpoint executes the generic `IStartLoginCommand` and `IRemoteLoginCallbackCommand`, whatever the remote family,
with two operations handled here: the local Authentication Center keeps the **pending remote logins**
([`AuthCenterPendingStore`](AuthCenterPendingStore.cs): in memory, one use, 10 minutes, at most 10,000) and the family
only runs its protocol.

1. **`IStartRemoteLoginOperationCommand`**: the scheme must belong to a remote family, the endpoint must be able to
   receive remote logins with a callback that the family allows for the scheme and that is on the origin of the party
   that relays the start (see below), the `ReturnUrl` must be a relative path.
   The core chooses the state, the family returns the URL and its private data, and the pending login keeps them with the
   scheme, the callback, the hash of the endpoint's correlation secret, `RememberMe` and an immutable copy of the
   `UserData`.
2. **`ICompleteRemoteLoginOperationCommand`** (it carries the callback built by the endpoint): the pending login is
   consumed (one use), its expiry is checked, the correlation presented by the endpoint must be the one of the start
   (**login CSRF**: only the caller that started a login can complete it), and the login is completed through the party
   that started it (the callback of the start is on the origin of the party that relays the completion). The family completes the login with the payload
   of its login provider, and the session is opened with the **user data of the start**: the callback never carries them.

**Binding an identity** (`IStartLoginCommand.BindToCurrentActor`): a logged in user adds a remote identity to its account.
The start requires the presented session at the `Critical` level, not impersonated: the pending login keeps this session
and its authentication. The completion (the callback doesn't carry the session cookies: the correlation proves the same
browser) requires the session to be still alive and not impersonated, then binds the identity through the
`IAutoBindingAccountService` (CK.DB.Auth's one only binds the identities asserted by a remote provider). An identity
already bound to the user is accepted, one bound to another user is refused (`Authentication.IdentityBoundToAnotherUser`),
no account is ever created and the successful result issues no session (`Authentication.IdentityBound`).

The `Code` of the callback is `[Sensitive]`: from a remote, it travels encrypted for the Authentication Center.

**The origins of the parties** ([`PartyOrigins`](PartyOrigins.cs)): the URLs that a party relays (the callback of a
remote login, the origin of a passkey ceremony) must be on the origin of the public URL of **that** party, the caller party
of the operation (`AuthenticationInfo.CallerPartyFullName`, see `CallerPartyExtensions.FindCallerParty`): the Authentication
Center's party for its own endpoints, the remote that relays the operation otherwise. A party can't start or complete a
login on another party's origin. The public URLs are the `IParty.Description`, announced by the remotes with their
accepted commands (see [CK.AppIdentity.Cris](../CK.AppIdentity.Cris/README.md)): they are derived from what the parties
state about themselves, the Authentication Center configures none of them.

## The footprint of the logins ([`AuthCenterPendingStore`](AuthCenterPendingStore.cs))

A login that needs more than one request (a remote login, a passkey ceremony) leaves a **pending item** between its start
and its completion. Its footprint is bounded in time and in memory, and nothing of it outlives the login.

**Where:** only in the Authentication Center, in memory: each `LocalAuthCenter` (the root and every tenant that is its own
Authentication Center) has its stores. A remote of an Authentication Center keeps nothing: its endpoint keeps only the
correlation secret of a remote login on the caller's side (a cookie for an HTTP endpoint, see
`IAuthenticationSessionEndpoint.PrepareRemoteLogin`), and the pending item keeps its hash.

| Store | Item | Lifetime | Capacity |
|---|---|---|---|
| `LocalAuthCenter.PendingRemoteLogins` | [`PendingRemoteLogin`](PendingRemoteLogin.cs), under its state | `LocalAuthCenter.PendingRemoteLoginLifetime`: 10 minutes | `LocalAuthCenter.MaxPendingRemoteLogins`: 10,000 |

A scheme family can have its own store of the same type (for an example in a package that depends on this one, see
the ceremonies of [CK.AppIdentity.AuthCenter.Passkey](../CK.AppIdentity.AuthCenter.Passkey/README.md)).

- **One use:** the completion takes the item (`TryTake`) before checking anything: success or failure (an expired login,
  a wrong correlation, a failed provider), the item is gone.
- **A full store refuses the start:** "Too many logins in progress. Please retry later." The logins are started
  anonymously: the capacity is what bounds the memory.
- **No timer:** the expired items are purged when an item is added to a full store (`TryAdd` calls `HasRoom`, that
  scans the store only when it is full, at most once per second), and `TryTake` drops an expired item it finds. An
  abandoned login stays in memory after its expiry until the store is full: at most the capacity of the store.
- **A restart cancels the logins in progress:** nothing is persisted.

**What remains after a login** is the session itself, if one is opened (see "Sessions" above): a file of the
`LocalFileStore` that holds the hashes of the secrets, deleted at its end by the hourly purge.

## The commands from its remotes

Its remotes (CK.AppIdentity.AuthCenter.Remote) send it the operations of their endpoints and the commands it
handles, over the Cris channel. The identity of their users is established by
[CK.AppIdentity.Cris.Authentication](../CK.AppIdentity.Cris.Authentication/README.md), with what this package provides:

- **The caller party policy** ([`AuthCenterCallerPartyService`](AuthCenterCallerParties.cs)): its remotes (that have its
  "AuthCenter" feature: they declare `"AuthCenterRemote"`) may act for any user up to `Normal` (a remote vouches for the users of its endpoints, a deferred
  command included); any other caller party is refused.
- **The user's proof** (see [CK.AppIdentity.AuthCenter](../CK.AppIdentity.AuthCenter/README.md#the-users-proof)):
  `LocalAuthCenter.CheckProofAsync` checks it against the session store, for a proof received here and for the
  `IVerifyCallerProofCommand` of any party of the System that relayed one (`VerifyCallerProofHandler`). For the proof of
  a routed command, it also checks its seal: signed by the session party (whose keys it has: it opened the session as
  its remote), for the asking party, with this proof, not replayed. The proved
  identity keeps its level. An invalid proof is ignored: the remote then only vouches, at most at `Normal`.
- **The sensitive fields** ([`AuthCenterFieldDecryptor`](AuthCenterFieldDecryptor.cs)) are decrypted on reception, before
  the validation and the execution. A clear value is refused, and so is a sensitive value from a party that is not one of
  its remotes. The encryption keys are the ones of the Authentication Center's party (`ILocalKeys.FindEncryptionKey`,
  CK.AppIdentity.KeyManagement): the party publishes the current one in its description.

A compromised remote can act only for the users it vouches for, at most at `Normal`: the high-value actions are
`Critical` and need the user's live proof.

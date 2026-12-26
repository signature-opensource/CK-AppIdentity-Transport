# CK.AppIdentity.AuthCenter.Oidc

The OpenID Connect logins of the Authentication Center ([CK.AppIdentity.AuthCenter.Local](../CK.AppIdentity.AuthCenter.Local/README.md): only an AuthCenter application references it; a remote only needs the commands):
the "Oidc.&lt;Suffix&gt;" schemes, with the authorization code flow and PKCE. The local Authentication Center alone holds the
client secrets: a remote's endpoint executes the start of a login and its callback, whose operations are handled by the
Authentication Center, like any session command.

An application that doesn't use OpenID Connect doesn't reference this package (nor Microsoft.IdentityModel).

## Configuration

```jsonc
"Local": {
  "AuthCenter": {
    "Oidc": {
      "Schemes": {
        "Google": {                                   // The scheme is "Oidc.Google".
          "Authority": "https://accounts.google.com", // https (http only on a loopback address).
          "Issuer": "...",                            // Optional: defaults to the Authority.
          "ClientId": "...",
          "ClientSecret": { "$SECRET": "Google:ClientSecret" },  // A secret: a handle, its value outside the files.
          "TokenEndpointAuthMethod": "...",           // Optional: "client_secret_basic" or "client_secret_post" (see below).
          "Scopes": "openid email",                   // "openid" is always included.
          "GetClaimsFromUserInfoEndpoint": false,     // Optional: true completes the claims with the UserInfo endpoint.
          "ExcludedClaims": [ "groups" ],             // Optional: exact names of claims not to keep.
          "AllowAccountCreation": false,              // Optional: true lets an unbound identity create an account.
          "CriticalLifetime": "00:05:00"              // Optional: how long a login is Critical (0: never).
        }
      }
    }
  }
}
```

[`AuthCenterOidcOption`](AuthCenterOidcOption.cs) is the "Oidc" option of the Authentication Center (opt-in:
its section, or `"Oidc": true`, enables it). Its configuration model is `AuthCenterOidcOptionConfiguration`: its `Schemes` by suffix,
each one an `OidcSchemeConfiguration` (checked: the authority, the client identifier and secret, the authentication
method, the suffix). Without this package the section is an unknown key of the Authentication Center. The client
secrets are secrets (`OidcSchemeConfiguration.ClientSecret` is a `ConfigurationSecretValue`): the
build reports a plain value, a handle `{ "$SECRET": "<Name>" }` keeps it out of the files (see CK.AppHost for its value).

## The family

The option creates an [`AuthCenterOidc`](AuthCenterOidc.cs) for every local Authentication Center (the root and the
tenants, dynamic ones included), with the schemes of its section (possibly none: the family still hides the "Oidc"
provider name in the scheme listing). They share one HTTP client ([`AuthCenterOidcHttpClient`](AuthCenterOidcHttpClient.cs),
disposed with the services). `AuthCenterOidc` is the
`IAuthCenterRemoteScheme` of these schemes: the core of the Authentication Center handles the remote login commands and the
pending logins, this package runs the protocol.

1. **Start:** the callback of the endpoint must be an https URL (http only on a loopback address) on the origin of the
   public URL of the party that relays the start: the AuthCenter itself or one of its remotes (`PartyOrigins` of
   [CK.AppIdentity.AuthCenter.Local](../CK.AppIdentity.AuthCenter.Local/README.md): derived from what the
   parties announce, never configured; the redirect URIs registered at the provider stay its configuration). The nonce and the PKCE verifier are
   generated here and kept with the pending login; the result is the authorization URL. A Critical login
   (`IStartLoginCommand.Critical`) adds `prompt=login` and `max_age=0`: the provider must authenticate the user again.
2. **Completion:** the code is redeemed (client secret + PKCE verifier) at the token endpoint (see the client
   authentication below) and the identity token is validated: signature (the provider's keys, read again once on an unknown
   key), issuer, audience, lifetime, then the protocol rules of `OpenIdConnectProtocolValidator` (nonce, `at_hash`, required
   claims). The messages are `OpenIdConnectMessage`: the protocol is the one of Microsoft.IdentityModel (the library of the
   ASP.NET handler, that cannot be used here: it is bound to an HTTP request, the Authentication Center receives Cris
   commands).
3. The login uses the **"Oidc" login provider**: its payload is an `IOidcLoginPayload`
   ([CK.AuthenticationInfo.Oidc](https://github.com/signature-opensource/CK-Auth-Abstractions/blob/stable/CK.AuthenticationInfo.Oidc/README.md):
   the payload of CK.DB.User.UserOidc for instance), filled with the `SchemeSuffix`, the `Sub` and the `Claims`. The start
   of a login checks it: without an "Oidc" login provider whose payload is one, the user is never sent to the identity
   provider. The session is opened like any login, with the `auth_time` of the identity token as the time of the
   authentication: the login is `Critical` only when this authentication is recent (see the Critical level in
   CK.AppIdentity.AuthCenter.Local's [README](../CK.AppIdentity.AuthCenter.Local/README.md)). A provider
   that ignores `prompt=login`, or doesn't send `auth_time`, gives `Normal` logins.

## The claims

The claims are kept **as received**, as one JSON object (objects, booleans and numbers stay what they are): the
projections to structured data belong to other packages.

- They are the claims of the validated identity token, completed by the UserInfo endpoint when
  `GetClaimsFromUserInfoEndpoint` is true (an explicit extra HTTP call per login, with the access token, used once and not
  kept). The UserInfo `sub` must be the identity token's, otherwise the login fails. On a conflict, the identity token wins:
  it is signed, UserInfo is not. A signed or encrypted UserInfo response (`application/jwt`) is not supported.
- The protocol claims (`AuthCenterOidc.ProtocolClaims`: `iss`, `aud`, `exp`, `iat`, `nbf`, `nonce`, `at_hash`, `c_hash`,
  `auth_time`, `azp`, `sid`, `amr`, `acr`) and `sub` (the identity itself) are never kept, nor the `ExcludedClaims` (exact
  names, no default list: the configured `Scopes` already limit what the provider sends).
- **They hold personal data** (address, phone, birth date...) as soon as the scopes request them.

**The client authentication at the token endpoint** is `client_secret_basic` by default, the default of the
specification: an HTTP Basic `Authorization` header, whose client id and secret are form-url-encoded before being joined
(RFC 6749 section 2.3.1: a `:` in the id or the secret stays unambiguous). Without `TokenEndpointAuthMethod`, the
`token_endpoint_auth_methods_supported` of the discovery document decides: `client_secret_basic` when it is absent or
announces it, `client_secret_post` (the secret in the body) only when it announces it and not the basic one. A provider
that announces neither (only `private_key_jwt`, `tls_client_auth`...) is refused at the start of the login: the user is
not sent to it. One method per request, the secret is never sent twice.

**One issuer per scheme:** `sub` is unique per issuer only and the identity of an actor is (scheme, sub). The issuer
announced by the provider and the `iss` of the tokens must be exactly the configured one: multi-tenant endpoints (whose
issuer varies) are not supported.

**No automatic binding, account creation on demand:** a login succeeds for an actor already bound to the identity. An
unbound identity creates an account only when its scheme has `AllowAccountCreation` (false by default) **and** the
application registers an `IAutoCreateAccountService`, that keeps its own conditions (an invitation in the `UserData`, a
domain...): the two checks add up. The service receives the payload, with the claims, to name the account. A binding on
the `email` claim is the classic account takeover path: it is not done.

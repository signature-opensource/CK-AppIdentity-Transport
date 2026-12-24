# CK.AppIdentity.AuthCenter.CKonf

The configurator's plugin of [CK.AppIdentity.AuthCenter.Local](../CK.AppIdentity.AuthCenter.Local/README.md) (see
[CK.CKonf.Abstractions](https://github.com/signature-opensource/CK-Engine/blob/stable/CK.CKonf.Abstractions/README.md)):
it shows the parties that are an Authentication Center in the architecture of the System.

The drawing of the `"AuthCenter"` section of a local party (`AuthCenterConfiguration`) is a `CKonfShape.Key` "AuthCenter": a
badge on the party. Its items are the options that the section allows (`"Passkey"`, `"Password"`, `"Oidc"`...).

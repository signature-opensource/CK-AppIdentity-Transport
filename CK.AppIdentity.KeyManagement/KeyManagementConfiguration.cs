using CK.Core;
using System;
using System.Collections.Generic;

namespace CK.AppIdentity.KeyManagement;

/// <summary>
/// The configuration of the "KeyManagement" feature (<see cref="KeyManagementFeatureDriver"/>).
/// <list type="bullet">
///   <item>The keys of a local party (in its "Local") are its security settings: they are read on the party only, never
///   from a "Defaults" above it (<see cref="DefaultsMode.None"/>: a value in a "Defaults" is an error).</item>
///   <item>The keys of a remote (<see cref="AutoTrustKey"/>, <see cref="MaxClockOffset"/>) are read along the levels: the
///   remote, then the "Defaults" above it.</item>
/// </list>
/// </summary>
[ConfigurationModel( Defaults = DefaultsMode.None )]
public sealed class KeyManagementConfiguration : IConfigurationModel
{
    /// <summary>
    /// The public half of an emergency key, whose private half is kept offline (the base64 SubjectPublicKeyInfo of a
    /// P-256 key).
    /// <para>
    /// Why: if the host is compromised, all the keys it holds are stolen with it. Only a key that was never on the host
    /// can then take the identity of the party back, without every remote having to approve a new identity.
    /// </para>
    /// <para>
    /// Not set (the default): the recovery key is created on the host, with the others. It can then repair the leak of
    /// the next key alone, not a compromise of the host. A warning says so.
    /// </para>
    /// <para>
    /// Set it before the first start of the party: it is read only when the identity is created. Setting or changing it
    /// later has no effect on an existing identity.
    /// </para>
    /// </summary>
    public string? RecoveryPublicKey { get; init; }

    /// <summary>
    /// The number of days after which the party replaces its identity key by a new one. 60 by default, from 7 to 3650
    /// (a value out of the range is adjusted with a warning).
    /// <para>
    /// Why: the identity key proves who the party is. Replacing it regularly limits how long a stolen one is useful.
    /// The remotes follow the change by themselves: nobody has to approve it.
    /// </para>
    /// <para>
    /// Lower: a stolen key is useful for less time, but a remote that stays disconnected is lost sooner: after more
    /// than 32 rotations (about 5 years with 60 days, 7 months with 7 days), an operator must approve the party again
    /// or update its trust anchor. Higher: the reverse.
    /// </para>
    /// <para>
    /// This is also the longest signature lifetime that this party accepts from the others: it must not be lower than
    /// their <see cref="MaxSignatureDays"/>, otherwise their signatures are refused.
    /// </para>
    /// <para>
    /// A lower value applies after the next rotation (the current key keeps the end it was created with), a higher one
    /// can trigger a rotation at the next start.
    /// </para>
    /// </summary>
    public int? KeyRotationDays { get; init; }

    /// <summary>
    /// The number of days that the working key of the party is valid. 7 by default, from 1 to 31 (a value out of the
    /// range is adjusted with a warning).
    /// <para>
    /// Why: the identity key is too precious to be used for each connection. It delegates to a short-lived working key
    /// that signs the connections to the remotes. A stolen working key stops working by itself, even if nobody notices
    /// the theft.
    /// </para>
    /// <para>
    /// Lower: a stolen working key is useful for less time. The cost is small: the party renews it alone, at half its
    /// life. Higher: rarely useful, a thief has more time.
    /// </para>
    /// </summary>
    public int? OperationalKeyDays { get; init; }

    /// <summary>
    /// The longest validity, in days, of what the party signs for the application: the tokens of an Authentication
    /// Center, its list of the parties, the approvals... 7 by default, from 1 to the <see cref="KeyRotationDays"/> (a
    /// value out of the range is adjusted with a warning).
    /// <para>
    /// Why: a signature stays valid until it expires, even when the key that made it has been replaced since. This is
    /// the upper bound of what the code can ask: a longer validity is an error.
    /// </para>
    /// <para>
    /// Lower: a signature made by mistake or with a stolen key is harmful for less time, but what must be signed again
    /// regularly (the list of the parties) expires sooner when this party is stopped. Higher: the reverse, and it must
    /// not be above the KeyRotationDays of the parties that check the signatures: they would refuse them.
    /// </para>
    /// </summary>
    public int? MaxSignatureDays { get; init; }

    /// <summary>
    /// A ticket, given by an operator, that lets this new party join the System without waiting for an approval (a
    /// secret: a handle in the configuration, its value outside the files).
    /// <para>
    /// Why: a new party is unknown to the Authentication Center, and an operator normally has to approve its key after
    /// its first start. With a ticket the approval is given in advance: the center trusts the key of the party at its
    /// first connection. The ticket also tells the party how to recognize the true center.
    /// </para>
    /// <para>
    /// Not set (the default): the party waits for the approval of an operator. Set it for the first start only: a
    /// ticket is used once and expires. Use an optional handle ("$SECRET?"), so that the next starts don't need it.
    /// </para>
    /// </summary>
    public ConfigurationSecretValue? EnlistTicket { get; init; }

    /// <summary>
    /// The parties that this party can recognize from the first contact: for each one, its full name and a checkpoint
    /// of its key history (its position and its digest, that the party logs when it starts).
    /// <para>
    /// Why: the first connection to a remote is the weak moment: nothing proves yet that it is the right one. An
    /// anchor, given by whoever deploys the parties, closes this gap: the key of the remote is verified from it,
    /// without any approval and without trusting the first one that answers.
    /// </para>
    /// <para>
    /// Set it for the parties that are known at deployment, the Authentication Center first. An anchored party can no
    /// longer be approved by an operator, and its <see cref="AutoTrustKey"/> is ignored. The regular rotations of its
    /// key are followed: the anchor must be updated only when it is too old (more than 32 rotations behind), when the
    /// party gets a new identity, or after a leak of one of its keys (to a checkpoint after the leak).
    /// </para>
    /// <para>
    /// In the store of a development solution, "#Dev" replaces the checkpoint: it is read from the running party. An
    /// invalid anchor prevents the start: it is never ignored.
    /// </para>
    /// </summary>
    public IReadOnlyDictionary<string, string>? TrustAnchors { get; init; }

    /// <summary>
    /// The secret key that encrypts, on the disk, the keys that protect the private data of the application: its
    /// identity keys when they are in files, its cookies... (the DataProtection key ring). The base64 of 32 random
    /// bytes, a secret: a handle in the configuration, its value outside the files.
    /// <para>
    /// Why: the key ring is in the store of the party. Unless it is encrypted by something that is elsewhere, a copy of
    /// the store (a backup, a stolen disk) gives all the keys away.
    /// </para>
    /// <para>
    /// Not set (the default): the key ring is protected by the machine when it is possible (the TPM with
    /// CK.AppIdentity.KeyManagement.Cng, otherwise the Windows account), and is not encrypted at all elsewhere, on
    /// Linux for instance: set it there. Set it also when the store must be readable after a move to another machine.
    /// </para>
    /// <para>
    /// Setting or changing it only applies to the new keys of the ring (one every 90 days). Losing it makes the ring
    /// unreadable: the party can't open its identity keys anymore. To change it, give the former value to
    /// <see cref="KeyRingPreviousKey"/>.
    /// </para>
    /// <para>
    /// Only for the root party: its tenants share its key ring.
    /// </para>
    /// </summary>
    public ConfigurationSecretValue? KeyRingKey { get; init; }

    /// <summary>
    /// The former value of the <see cref="KeyRingKey"/>, after a change (a secret).
    /// <para>
    /// Why: the existing keys of the ring stay encrypted by the former value. This one is only used to read them, never
    /// to encrypt.
    /// </para>
    /// <para>
    /// Set it when the KeyRingKey is changed, to the value it had. Without it, what the former key encrypted is
    /// unreadable. Only one former key is supported: don't change the KeyRingKey again while the ring still has keys
    /// encrypted by the older one.
    /// </para>
    /// <para>
    /// Only for the root party, like the KeyRingKey.
    /// </para>
    /// </summary>
    public ConfigurationSecretValue? KeyRingPreviousKey { get; init; }

    /// <summary>
    /// What to do with the key of a remote that is not known yet: "Never" (the default) or "Once".
    /// <para>
    /// Why: before the first connection, nothing proves that the one that answers is the right remote. Someone has to
    /// decide to trust it.
    /// </para>
    /// <para>
    /// "Never": an operator approves the remote (or the remote has a trust anchor in the "TrustAnchors" of the local
    /// party, or an enlistment ticket). "Once": the first key that the remote presents is trusted, without any check.
    /// This is convenient on a development machine or a closed network, but whoever answers first is trusted.
    /// </para>
    /// <para>
    /// "Once" only applies to the first contact: when a key is known, an unrelated one is always refused. It is ignored
    /// for a remote that has a trust anchor, and refused for the instances of an open template.
    /// </para>
    /// </summary>
    [ConfigurationDefaults( DefaultsMode.MergeKeyByKey )]
    public AutoTrustKey? AutoTrustKey { get; init; }

    /// <summary>
    /// The largest difference accepted between the clocks of this party and of the remote. 5 minutes by default, from 1
    /// to 20 minutes (a value out of the range is an error).
    /// <para>
    /// Why: each connection carries its time, so that a recorded one can't be sent again later. Two clocks are never
    /// exactly the same: some difference has to be accepted.
    /// </para>
    /// <para>
    /// Lower: stricter, but a remote whose clock drifts can't connect anymore. Higher: only for a remote whose clock
    /// can't be synchronized. An expired working key of the remote is also accepted for this extra time. The right fix
    /// is usually to synchronize the clocks (NTP).
    /// </para>
    /// </summary>
    [ConfigurationDefaults( DefaultsMode.MergeKeyByKey )]
    public TimeSpan? MaxClockOffset { get; init; }

    /// <inheritdoc />
    public void Validate( IConfigurationValidationContext context )
    {
        // A combination of names ("Never, Once") is not a value: this is a security switch, a typo must not grant trust.
        if( AutoTrustKey is { } a && !Enum.IsDefined( a ) ) context.Error( $"'{context.Path}:AutoTrustKey' must be '{KeyManagement.AutoTrustKey.Never}' or '{KeyManagement.AutoTrustKey.Once}'." );
        if( MaxClockOffset is { } o && (o < TimeSpan.FromMinutes( 1 ) || o > TimeSpan.FromMinutes( 20 )) )
        {
            context.Error( $"'{context.Path}:MaxClockOffset' is {o}: between '00:01:00' (1 minute) and '00:20:00' (20 minutes) is expected." );
        }
    }
}

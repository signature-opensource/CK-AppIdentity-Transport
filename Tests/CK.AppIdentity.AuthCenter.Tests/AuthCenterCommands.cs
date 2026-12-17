using CK.Auth;
using CK.Core;
using CK.Cris;

namespace CK.AppIdentity.AuthCenter.Tests;

/// <summary>
/// A command handled by the AuthCenter: its handler answers with the actor established by the AuthCenter.
/// </summary>
public partial interface IWhoAmIAtTheAuthCenterCommand : ICommand<string>, ICommandAuthNormal
{
}

/// <summary>
/// Another command handled by the AuthCenter.
/// </summary>
public partial interface INotAuthCenterCommand : ICommand<string>, ICommandAuthNormal
{
}

/// <summary>
/// The handlers of the test commands, on the AuthCenter only.
/// </summary>
public sealed class AuthCenterOnlyHandlers : ISingletonAutoService
{
    [CommandHandler]
    public string Handle( IWhoAmIAtTheAuthCenterCommand command, AuthenticationInfo authentication ) => $"{authentication.UnsafeActor.ActorName} at the AuthCenter";

    [CommandHandler]
    public string Handle( INotAuthCenterCommand command ) => "Executed.";
}

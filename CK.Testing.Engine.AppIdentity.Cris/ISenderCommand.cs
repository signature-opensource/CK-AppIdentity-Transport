using CK.Cris;

namespace CK.Testing.Engine.AppIdentity.Cris;

/// <summary>
/// This command is sent by the Sender and handled by
/// the Listener (<see cref="ListenerHandler.HandleAsync(ISenderCommand, ICrisCommandContext)"/>).
/// </summary>
public partial interface ISenderCommand : ICommand<string>
{
    string Message { get; set; }
}

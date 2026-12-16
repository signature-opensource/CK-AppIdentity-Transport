using CK.Core;
using System;

namespace CK.AppIdentity.Cris;

/// <summary>
/// Binds <see cref="CrisChannelFeatureDriver"/> to its engine: its implementation (CK.Setup.CrisChannelEngineAttributeImpl
/// in CK.AppIdentity.Cris.Engine) compiles the frontiers of the channels of every App that contains the decorated type
/// (see <see cref="CrisChannelConfiguration.Frontier"/>).
/// </summary>
[AttributeUsage( AttributeTargets.Class, AllowMultiple = false, Inherited = false )]
public sealed class CrisChannelEngineAttribute : EngineAttribute
{
    /// <summary>
    /// Initializes a new <see cref="CrisChannelEngineAttribute"/>.
    /// </summary>
    public CrisChannelEngineAttribute()
        : base( "CK.Setup.CrisChannelEngineAttributeImpl, CK.AppIdentity.Cris.Engine" )
    {
    }
}

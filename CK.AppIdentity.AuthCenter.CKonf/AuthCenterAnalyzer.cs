using CK.AppIdentity.AuthCenter;
using CK.Core;
using System;
using System.Collections.Generic;
using System.Linq;

namespace CK.Setup.AuthCenter;

/// <summary>
/// Draws the "AuthCenter" feature of a local party: the party is an Authentication Center. Its items are the options of the
/// feature that the section allows (its scheme families).
/// </summary>
public sealed class AuthCenterAnalyzer : ICKonfSectionAnalyzer
{
    static readonly HashSet<string> _properties = typeof( AuthCenterConfiguration ).GetProperties().Select( p => p.Name ).ToHashSet( StringComparer.OrdinalIgnoreCase );

    /// <inheritdoc />
    public void Analyze( IActivityMonitor monitor, CKonfSection section, CKonfReport report )
    {
        var d = report.Draw( CKonfShape.Key, AuthCenterFeature.Name );
        // The keys that are not the ones of the model are its options (the model is closed).
        foreach( var o in section.Value.GetChildren() )
        {
            if( _properties.Contains( o.Key ) || o.Key.StartsWith( '$' ) || "false".Equals( o.Value, StringComparison.OrdinalIgnoreCase ) ) continue;
            d.AddItem( o.Key, null, o.Path );
        }
    }
}

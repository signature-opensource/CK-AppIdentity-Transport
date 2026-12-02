using CK.Core;
using NUnit.Framework;
using static CK.Testing.MonitorTestHelper;

namespace CK.AppIdentity.AuthCenter.Tests;

[SetUpFixture]
public class TestHelperSetupDefaultStorePath
{
    [OneTimeSetUp]
    public void RunBeforeAnyTests()
    {
        var testDefault = TestHelper.TestProjectFolder.AppendPart( "TestStore" );
        AppIdentityConfiguration.DefaultStoreRootPath = testDefault;
        Throw.CheckState( AppIdentityConfiguration.DefaultStoreRootPath == testDefault );
    }
}

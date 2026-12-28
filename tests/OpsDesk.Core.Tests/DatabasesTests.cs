using OpsDesk.Core.Databases;
using Xunit;

namespace OpsDesk.Core.Tests;

public class DatabasesTests
{

    [Fact]
    public void LongName_Rejected() =>
        Assert.Throws<ArgumentException>(() => DbProbe.ValidateDbName(new string('a', 64)));

}

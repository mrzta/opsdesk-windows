using OpsDesk.Core.Mail;
using Xunit;

namespace OpsDesk.Core.Tests;

public class MailQueueIdTests
{
    [Theory]
    [InlineData("4A1B2C3D4E")]
    [InlineData("4Xk2yL5v3Bz1")]
    public void AcceptsShortAndLongQueueIds(string id) => Assert.Equal(id, MailValidation.ValidatePostfixQueueId(id));

    [Theory]
    [InlineData("ALL")]
    [InlineData("-d")]
    [InlineData("abc;rm")]
    [InlineData("a b")]
    [InlineData("")]
    public void RejectsUnsafeQueueIds(string id) => Assert.ThrowsAny<ArgumentException>(() => MailValidation.ValidatePostfixQueueId(id));
}

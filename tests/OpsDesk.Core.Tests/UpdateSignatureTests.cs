using System.Security.Cryptography;
using System.Text;
using OpsDesk.Core.Updates;
using Xunit;

namespace OpsDesk.Core.Tests;

public class UpdateSignatureTests
{
    private static (string pub, Func<byte[], string> sign) NewKey()
    {
        var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string pub = Convert.ToBase64String(ecdsa.ExportSubjectPublicKeyInfo());
        return (pub, d => Convert.ToBase64String(ecdsa.SignData(d, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
    }

    [Fact]
    public void ValidSignatureVerifies_TamperedDataAndWrongKeyFail()
    {
        var (pub, sign) = NewKey();
        byte[] data = Encoding.UTF8.GetBytes("abc  file.exe\n");
        string sig = sign(data);

        Assert.True(UpdateChecker.VerifyChecksumSignature(data, sig, pub));
        Assert.False(UpdateChecker.VerifyChecksumSignature(Encoding.UTF8.GetBytes("evil  file.exe\n"), sig, pub));
        Assert.False(UpdateChecker.VerifyChecksumSignature(data, sig, NewKey().pub));
        Assert.False(UpdateChecker.VerifyChecksumSignature(data, "not base64!", pub));
        Assert.False(UpdateChecker.VerifyChecksumSignature(data, sig, "garbage"));
    }
}

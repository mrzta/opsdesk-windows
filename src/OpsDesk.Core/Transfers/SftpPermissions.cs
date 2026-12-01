using System.Globalization;

namespace OpsDesk.Core.Transfers;

public static class SftpPermissions
{
    /// <summary>SSH.NET's ChangePermissions(short) takes decimal-coded octal (644), not a bitmask (0x1A4).</summary>
    public static short ToSshNetMode(int unixMode) =>
        short.Parse(Convert.ToString(unixMode & 0xFFF, 8), CultureInfo.InvariantCulture);
}

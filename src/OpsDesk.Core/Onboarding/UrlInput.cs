namespace OpsDesk.Core.Onboarding;

/// <summary>Parsing helpers for user-typed domains and URLs in setup forms.</summary>
public static class UrlInput
{
    /// <summary>Accepts "host", "host:port", "https://host:port/path" and "[::1]:8443"; returns false for anything unusable.</summary>
    public static bool TryParseHostPort(string? raw, out string host, out int port)
    {
        host = "";
        port = 443;
        string s = (raw ?? "").Trim();
        if (s.Length == 0) return false;

        if (s.Contains("://", StringComparison.Ordinal))
        {
            if (!Uri.TryCreate(s, UriKind.Absolute, out Uri? uri) || uri.Scheme is not ("http" or "https") || string.IsNullOrEmpty(uri.Host)) return false;
            host = uri.DnsSafeHost.Trim('[', ']');
            if (host.Length == 0) return false;
            port = uri.Port;
            return true;
        }

        int slash = s.IndexOfAny(['/', '?', '#']);
        if (slash >= 0) s = s[..slash];
        if (s.Length == 0) return false;

        if (s.StartsWith('['))
        {
            int close = s.IndexOf(']');
            if (close < 0) return false;
            host = s[1..close];
            string rest = s[(close + 1)..];
            if (rest.Length == 0) return host.Length > 0;
            return rest[0] == ':' && TryPort(rest[1..], out port) && host.Length > 0;
        }

        int colon = s.LastIndexOf(':');
        if (colon >= 0)
        {
            if (s.IndexOf(':') != colon) return false;
            host = s[..colon];
            return host.Length > 0 && !host.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)) && TryPort(s[(colon + 1)..], out port);
        }

        host = s;
        return !host.Any(c => char.IsWhiteSpace(c) || char.IsControl(c));
    }

    public static bool IsHttpUrl(string? text) =>
        Uri.TryCreate((text ?? "").Trim(), UriKind.Absolute, out Uri? u) && u.Scheme is "http" or "https" && !string.IsNullOrEmpty(u.Host);

    private static bool TryPort(string text, out int port) =>
        int.TryParse(text, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out port) && port is > 0 and < 65536;
}

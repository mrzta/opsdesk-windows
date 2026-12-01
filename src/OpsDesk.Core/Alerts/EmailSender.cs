using System.Net;
using System.Net.Mail;
using OpsDesk.Core.Abstractions;

namespace OpsDesk.Core.Alerts;

/// <summary>SMTP delivery (STARTTLS) for <see cref="ChannelKind.Email"/> channels. The password is never logged.</summary>
public static class EmailSender
{
    /// <summary>Splits "host", "host:port", "[v6]" or "[v6]:port" (default 587); null when malformed. IPv6 hosts are returned without brackets.</summary>
    public static (string Host, int Port)? ParseServer(string server)
    {
        string s = server.Trim();
        if (s.Length == 0 || s.Contains('/') || s.Any(c => char.IsWhiteSpace(c) || char.IsControl(c))) return null;

        if (s[0] == '[')
        {
            int close = s.IndexOf(']');
            if (close < 2) return null;
            string v6 = s[1..close];
            if (!IPAddress.TryParse(v6, out _)) return null;
            string rest = s[(close + 1)..];
            if (rest.Length == 0) return (v6, 587);
            return rest[0] == ':' && TryPort(rest[1..], out int p6) ? (v6, p6) : null;
        }

        // Unbracketed IPv6 literal: no port can be expressed.
        if (s.Count(c => c == ':') > 1) return IPAddress.TryParse(s, out _) ? (s, 587) : null;

        int colon = s.LastIndexOf(':');
        if (colon < 0) return (s, 587);
        return colon > 0 && TryPort(s[(colon + 1)..], out int port) ? (s[..colon], port) : null;
    }

    private static bool TryPort(string text, out int port) =>
        int.TryParse(text, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out port) && port is > 0 and < 65536;

    public static MailMessage? BuildMessage(NotificationChannel channel, string message)
    {
        string fromText = string.IsNullOrWhiteSpace(channel.From) ? channel.Username : channel.From;
        if (!MailAddress.TryCreate(fromText, out MailAddress? from) || !MailAddress.TryCreate(channel.Target, out MailAddress? to)) return null;
        string firstLine = message.Split('\n')[0].Trim();
        string subject = "OpsDesk: " + (firstLine.Length > 80 ? firstLine[..80] : firstLine);
        // Header values may not contain line breaks.
        subject = subject.Replace('\r', ' ').Replace('\n', ' ');
        return new MailMessage(from, to) { Subject = subject, Body = message };
    }

    public static async Task<bool> SendAsync(NotificationChannel channel, ISecretProtector protector, string message, CancellationToken ct = default)
    {
        if (ParseServer(channel.Url) is not var (host, port)) return false;
        using MailMessage? mail = BuildMessage(channel, message);
        if (mail is null) return false;
        string? password = protector.Unprotect(channel.ProtectedToken);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        try
        {
            if (port == 465)
                return await SendImplicitTlsAsync(host, port, mail, channel.Username, password, timeout.Token).ConfigureAwait(false);

            // SmtpClient is the only in-box SMTP stack; it only speaks STARTTLS, so 465 is handled above.
            using var client = new SmtpClient(host, port) { EnableSsl = true, Timeout = 15000 };
            if (!string.IsNullOrWhiteSpace(channel.Username))
                client.Credentials = new NetworkCredential(channel.Username, password ?? string.Empty);
            await client.SendMailAsync(mail, timeout.Token).ConfigureAwait(false);
            return true;
        }
        catch (Exception ex) when (ex is SmtpException or IOException or InvalidOperationException or OperationCanceledException
            or System.Net.Sockets.SocketException or System.Security.Authentication.AuthenticationException or FormatException)
        {
            return false;
        }
    }

    /// <summary>Minimal SMTP-over-TLS (port 465) client: EHLO, AUTH PLAIN, one message. Body is base64 so no dot-stuffing is needed.</summary>
    private static async Task<bool> SendImplicitTlsAsync(string host, int port, MailMessage mail, string username, string? password, CancellationToken ct)
    {
        using var tcp = new System.Net.Sockets.TcpClient();
        await tcp.ConnectAsync(host, port, ct).ConfigureAwait(false);
        using var ssl = new System.Net.Security.SslStream(tcp.GetStream(), false);
        await ssl.AuthenticateAsClientAsync(new System.Net.Security.SslClientAuthenticationOptions { TargetHost = host }, ct).ConfigureAwait(false);
        using var reader = new StreamReader(ssl, System.Text.Encoding.ASCII, false, 1024, leaveOpen: true);

        async Task<int> ReplyAsync()
        {
            int code = 0;
            while (true)
            {
                string? line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                if (line is null || line.Length < 3 || !int.TryParse(line.AsSpan(0, 3), out code)) return 0;
                if (line.Length == 3 || line[3] != '-') return code;
            }
        }

        async Task<int> CommandAsync(string command)
        {
            byte[] data = System.Text.Encoding.ASCII.GetBytes(command + "\r\n");
            await ssl.WriteAsync(data, ct).ConfigureAwait(false);
            await ssl.FlushAsync(ct).ConfigureAwait(false);
            return await ReplyAsync().ConfigureAwait(false);
        }

        if (await ReplyAsync().ConfigureAwait(false) != 220) return false;
        if (await CommandAsync("EHLO opsdesk.invalid").ConfigureAwait(false) != 250) return false;
        if (!string.IsNullOrWhiteSpace(username))
        {
            string cred = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("\0" + username + "\0" + (password ?? string.Empty)));
            if (await CommandAsync("AUTH PLAIN " + cred).ConfigureAwait(false) != 235) return false;
        }
        if (await CommandAsync($"MAIL FROM:<{mail.From!.Address}>").ConfigureAwait(false) != 250) return false;
        foreach (MailAddress to in mail.To)
            if (await CommandAsync($"RCPT TO:<{to.Address}>").ConfigureAwait(false) is not (250 or 251)) return false;
        if (await CommandAsync("DATA").ConfigureAwait(false) != 354) return false;

        string subject = "=?utf-8?B?" + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(mail.Subject)) + "?=";
        string body = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(mail.Body), Base64FormattingOptions.InsertLineBreaks);
        string data2 = $"From: {mail.From.Address}\r\nTo: {string.Join(", ", mail.To.Select(a => a.Address))}\r\nSubject: {subject}\r\n"
            + $"Date: {DateTimeOffset.Now:r}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{body}\r\n.";
        if (await CommandAsync(data2).ConfigureAwait(false) != 250) return false;
        try { await CommandAsync("QUIT").ConfigureAwait(false); }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or InvalidOperationException) { }
        return true;
    }
}

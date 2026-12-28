using System.Net;
using System.Net.Mail;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Notifications;

namespace OpsDesk.Core.Alerts;

/// <summary>SMTP delivery (STARTTLS) for <see cref="ChannelKind.Email"/> channels. The password is never logged.</summary>
public static class EmailSender
{
    /// <summary>"host", "host:port", "[v6]" or "[v6]:port" (587 without a port); null when it is none of these.</summary>
    public static (string Host, int Port)? ParseServer(string server) =>
        new ChannelRequest(ChannelKind.Email, server).Call("mailServer", NotificationCoreJson.Default.MailServer) is { } found ? (found.Host, found.Port) : null;

    public static MailMessage? BuildMessage(NotificationChannel channel, string message)
    {
        string fromText = string.IsNullOrWhiteSpace(channel.From) ? channel.Username : channel.From;
        if (!MailAddress.TryCreate(fromText, out MailAddress? from) || !MailAddress.TryCreate(channel.Target, out MailAddress? to)) return null;
        string subject = new ChannelRequest(ChannelKind.Email, null, Message: message).Call("mailSubject", NotificationCoreJson.Default.String)!;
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

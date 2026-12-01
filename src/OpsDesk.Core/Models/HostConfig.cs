namespace OpsDesk.Core.Models;

public enum HostAuthMethod
{
    PrivateKey = 0,
    Password = 1,
    SshAgent = 2
}

public enum PrivilegeEscalationMode
{
    None = 0,
    SudoNoPass = 1,
    SudoPrompt = 2,
    Doas = 3
}

public enum HostConnectionMode
{
    Ssh = 0,
    Agent = 1
}

public sealed class HostConfig
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public string Group { get; set; } = "Default";
    /// <summary>Free-form tags (e.g. prod, homelab, vps) for filtering and grouping. Case-insensitive; blanks ignored.</summary>
    public List<string> Tags { get; set; } = [];
    public string Hostname { get; set; } = string.Empty;
    public int Port { get; set; } = 22;
    public string Username { get; set; } = "root";
    public HostAuthMethod AuthMethod { get; set; } = HostAuthMethod.PrivateKey;
    public string PrivateKeyPath { get; set; } = @"~/.ssh/id_ed25519";
    /// <summary>Preferred ssh-agent identity (SHA256 fingerprint, key comment or file name). Empty = offer capped list.</summary>
    public string? AgentKeyFingerprint { get; set; }

    /// <summary>
    /// Windows DPAPI-protected password or SSH private key passphrase (base64).
    /// </summary>
    public string? ProtectedSecret { get; set; }

    /// <summary>KeePass entry path; when set the password/passphrase is read from KeePass instead of ProtectedSecret.</summary>
    public string? KeePassEntry { get; set; }

    public HostConnectionMode ConnectionMode { get; set; } = HostConnectionMode.Ssh;

    /// <summary>
    /// Reserved for future Linux Agent hybrid transport (e.g. https://host:9443).
    /// </summary>
    public string? AgentEndpoint { get; set; }

    public PrivilegeEscalationMode ElevationMode { get; set; } = PrivilegeEscalationMode.None;

    /// <summary>Optional OpenSSH-style jump host chain (e.g. bastion.example.com or user@jump:2222,hop2).</summary>
    public string? ProxyJump { get; set; }

    public bool Enabled { get; set; } = true;

    /// <summary>
    /// True for a host that has never been reached since it was added or its endpoint changed. Inverted on purpose:
    /// hosts saved before this flag existed deserialize as false (= verified) and keep alerting as before.
    /// See <see cref="HostVerification"/>.
    /// </summary>
    public bool Unverified { get; set; }

    /// <summary>User said containers aren't used here: the Containers page hides the host and stops counting it as unchecked.</summary>
    public bool HideFromContainers { get; set; }

    public HostConfig Clone() => new()
    {
        Id = Id,
        Name = Name,
        Group = Group,
        Tags = [.. Tags],
        Hostname = Hostname,
        Port = Port,
        Username = Username,
        AuthMethod = AuthMethod,
        PrivateKeyPath = PrivateKeyPath,
        AgentKeyFingerprint = AgentKeyFingerprint,
        ProtectedSecret = ProtectedSecret,
        KeePassEntry = KeePassEntry,
        ConnectionMode = ConnectionMode,
        AgentEndpoint = AgentEndpoint,
        ElevationMode = ElevationMode,
        ProxyJump = ProxyJump,
        Enabled = Enabled,
        Unverified = Unverified,
        HideFromContainers = HideFromContainers
    };
}

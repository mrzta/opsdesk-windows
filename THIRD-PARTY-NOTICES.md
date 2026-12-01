# Third-party notices

OpsDesk itself is released under the MIT License (see `LICENSE`). It is built on the following open-source and
redistributable components. Each remains under its own license; see the linked project for the full text.

| Component | Use | License |
|---|---|---|
| [SSH.NET](https://github.com/sshnet/SSH.NET) | SSH, SFTP and port forwarding | MIT |
| [FluentFTP](https://github.com/robinrodricks/FluentFTP) | FTP/FTPS transfers | MIT |
| [AWSSDK.S3](https://github.com/aws/aws-sdk-net) | S3-compatible object storage browser | Apache-2.0 |
| [Microsoft.Data.Sqlite](https://github.com/dotnet/efcore) | Local metric history database | MIT |
| [SQLitePCLRaw](https://github.com/ericsink/SQLitePCL.raw) (`SQLitePCLRaw.bundle_e_sqlite3`, transitive of Microsoft.Data.Sqlite; bundles the public-domain SQLite engine) | SQLite native bindings | Apache-2.0 (Copyright 2014-2023 Zumero, LLC; Eric Sink) |
| [CommunityToolkit.Mvvm](https://github.com/CommunityToolkit/dotnet) | MVVM helpers | MIT |
| [Windows App SDK](https://github.com/microsoft/WindowsAppSDK) | WinUI 3 runtime | Microsoft Software License Terms (redistributable) |
| [System.Diagnostics.EventLog](https://github.com/dotnet/runtime) | Windows Event Log integration | MIT |
| .NET runtime and libraries | Application runtime (self-contained build) | MIT |

## Optional external tools

OpsDesk can call these programs if you have installed them. They are not bundled or redistributed with OpsDesk.

- [KeePassXC](https://keepassxc.org/) (`keepassxc-cli`) for KeePass-backed credentials (GPL-2.0/3.0)
- OpenSSH agent, restic, borg, Docker and other tools that run on **your servers** over SSH

## Trademarks

All product names, logos and brands are property of their respective owners. Their use here is for identification only
and does not imply endorsement.

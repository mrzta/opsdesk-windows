### What's new (v2.3.16)

2.3 is the same program as 2.2.15 with a new number, because so much changed since 2.2.

- **Backups, please update your sets:** OpsDesk's backup scripts are now tested with real restic, borg, Docker and databases before every release, and that brought up faults. *Update now* on *Backups* replaces the scripts on your servers. Snapshots and passwords stay.
- **A database that was down** no longer leaves an empty backup as the newest one. Those pushed out good backups after some days. Restores skip the empty ones that are already there.
- **Redis** backups work. They always failed.
- **Ubuntu 22.04:** backups with its older restic work.
- **After a power cut** during a backup, the next run works again by itself.
- **Replace live data** also works when the folder, volume or database is gone, on a new server too, and on older restic versions for folders with links.
- **Test restore** works for MariaDB, and for a newer PostgreSQL on the server itself.
- **Nothing is skipped in silence:** a folder that is only a link, or a network volume that is not mounted, now gives a clear message instead of an empty backup.
- **New S3 buckets:** installing a set no longer waits 15 minutes.
- **Changed server key:** in rare cases OpsDesk refused a server without asking again until it was restarted.
- **Monitors:** showing the details of another monitor could close OpsDesk. A server without curl and wget no longer turns a healthy site into "Degraded", and the columns stay in line when you resize the window.
- **Kubernetes port-forward** opens your service. It led to a different port of the server, and a closed one blocked the next try.
- **Kubernetes** says when the cluster cannot be reached, and marks nodes that take no new pods and services without a ready pod.
- **When a button fails,** a line above the page says why. Before, it was only in the log.
- **Settings:** *Refresh every* is still set after a restart.
- **No early good news:** *Backups* calls nothing protected until every server has answered. A switched-off Proxmox node says *Offline*, and a server without Docker is no longer called unreadable.
- **Clearer hints:** messages and the setup guide name pages and buttons as they are called now, and a window with an empty required field stays open.

### What's new (v2.2.14)

- **Never on the wrong server:** *Files*, *Databases* and *S3 Storage* clear their list as soon as you pick another server or storage. Before, the old list stayed until the new one had answered, so *Delete* or *Dump* on an old row could go to the wrong place.
- **Databases:** one list with the health of each database first. *Add…* is a small window, and databases you add yourself are kept.
- **Files:** the server and this PC side by side, with nothing cut off. Tick files on either side and copy them across.
- **S3 Storage:** a key that may only open one bucket now works. Enter that bucket with the storage.
- **Fleet:** a new server is no longer marked with a warning only because it was never scanned.
- **Simpler pages:** no more *Related* links that repeat the menu, fewer doubled buttons, and plainer words.
- **Backup of your settings and cloud sync:** these now include your notification choices and the databases you added.

### What's new (v2.2.13)

- **Backups, please update your sets:** scripts from earlier versions could delete backups, because only the newest snapshot of a whole set stayed for each day. OpsDesk now shows which sets are affected on *Backups*, and *Update now* replaces their scripts. Snapshots and passwords stay.
- **More reliable backups:** a dump that stops halfway is no longer kept as the newest backup, an interrupted run counts as failed, and database backups keep working after a stack update. PostgreSQL and `/etc` backups that always failed now work.
- **Restores:** *Replace live data* restores the backup itself. For folders and volumes it could take the safety snapshot it had just made.
- **Terminal:** it uses the whole page, scrolls back with the mouse wheel, and *Find* jumps to the matches. Making the window smaller no longer loses lines.
- **Databases:** containers are read and dumped with their own user and database.
- **Never twice:** when the connection drops during a command, the command is not sent again.
- **Your data:** a settings file that cannot be read is kept as a copy before a new one is saved.
- **Security:** fail2ban also guards SSH on another port, and OpsDesk warns before a fix would lock itself out.

### What's new (v2.2.11)

- **Shorter questions:** when something is about to change on a server, OpsDesk asks in one sentence with the action and *Cancel*. The script is behind *Show script*, and long lines are no longer cut off.
- **No question when nothing changes:** previewing a backup, checking a repository, validating a DNS resolver and forwarding a Kubernetes port start right away.
- **Still careful where it matters:** risky actions keep their warning and, for the most serious ones, typing the name. Commands from the AI assistant and your own commands are always shown in full.
- **Containers:** the update window lists what is new for each stack, and the clean-up window no longer cuts off its warning.

### What's new (v2.2.9)

- **Updates come to you:** OpsDesk looks for a new version once a day and tells you when there is one. *Install and restart* does the rest. You can switch the daily check off in *Settings*. The Microsoft Store version is still updated by the Store.
- **Email page removed.** Before 2.2.9, deleting a mailbox there also erased its mail on the server.
- **Backups, databases and security reworked:** clearer pages with fewer steps. Open each installed backup set once with *Edit* and *Save*, so its server gets the new scripts.
- **No more good news about things nobody checked:** Security, Containers and the monitor import now say when a server could not be read. A site that fails its first check shows "Retrying" instead of "Up".
- **Notifications:** snooze now also works for backups, DNS and security, there are no false "Recovered" messages any more, and all notification settings are together on *Alerts*.
- **Easier to reach:** *Run on hosts* has a button on Fleet, *More pages* can open a page directly, and the buttons of a container stay visible in a narrow window.
- **Files:** the copy arrows point the right way.
- **Smaller and simpler inside:** more of the logic runs in the built-in Rust library, and unused code is gone. The "Linux Agent" choice, which never worked, is gone too; every server uses SSH.

### What's new (v2.2.5)

- **New core:** most of the logic behind the pages (containers, Kubernetes, databases, DNS, monitoring, security and the terminal) now runs in a built-in Rust library. Pages and settings stay the same, and nothing extra has to be installed.
- **Route 53 removed:** Amazon Route 53 zones can no longer be connected. The other DNS providers are unchanged.
- **Safer commands:** names with hidden characters are refused before a command is built.

### What's new (v2.2.4)

- **Fleet layout fixes:** KPI strip switches to a 2×2 grid on narrower windows instead of crushing cards; OS/group metadata and CPU/memory/disk header rows no longer overlap; host footer uptime/load and action buttons share one aligned row.
- **Responsive toolbars & overflow fixes:** wrapped header action bars on Certificates & DNS and Data & Backups in horizontal scroll views, widened Settings (`MaxWidth="920"`) with scrollable Logging/About button rows, wrapped the Alerts subtitle, and separated the AI Ops message copy button from the role/timestamp header.
- **Reliability fixes:** thread-safe toast progress sequence counter, null/surrogate-safe tray balloon truncation with post-show cleanup, and a shutdown guard preventing background monitors from starting after the window closes.
- **Microsoft Store package:** multi-arch `x64` + `ARM64` bundle (`2.2.4.0`).

### What's new (v2.2.2)

- **Updates now come from GitHub:** *Settings > Check for updates* looks at github.com/mrzta/opsdesk, where every new version can be downloaded without an account.
- **One file to install:** download the setup file there and run it.

### What's new (v2.2.0)

- **Security page redesigned:** per-host grades and passed checks, findings you can accept as a risk, intrusion prevention (local attacks in full, community blocklist as a count with IP lookup), and Exposure, Access and Credentials tabs. Pausing enforcement asks you to type the host name and resumes on its own.
- **DNS zones redesigned:** a zones list with a detail pane, provider icons, record counts and issue badges. Providers connect with read-only tokens kept encrypted (only the last 4 characters are ever shown again); the old single Cloudflare token moves over automatically.
- **Read-only DNS health checks** on every zone, refreshed in the background: exposed proxied origins, dangling CNAMEs, stale host IPs, SPF, DKIM, DMARC, CAA, DNSSEC and nameserver mismatches. Findings raise notifications.
- **Optional Terraform drift check per zone:** compares live records with your Terraform state, read-only (never plans or applies).
- **Data & Backups redesigned:** one page for the whole fleet with an A–F data-safety grade for every database, volume and path. Backup sets use restic or borg, with multiple repositories including off-site, scheduled checks and automatic test restores.
- **Safer restores:** test restores go to a temporary container or folder; real restores default to a new target, and restoring in place takes a fresh safety snapshot first.
- **Backup alerts:** failed runs, stale snapshots, failed checks and failed test restores now send notifications.
- **New home:** OpsDesk now lives in this repository, and the in-app update check follows it.

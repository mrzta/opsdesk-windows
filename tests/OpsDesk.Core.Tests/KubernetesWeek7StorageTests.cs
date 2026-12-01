using System.Text.Json;
using OpsDesk.Core.Kubernetes;
using OpsDesk.Core.Models;
using Xunit;

namespace OpsDesk.Core.Tests;

public class KubernetesWeek7StorageTests
{
    private const string VolumesFixture = """
        warning: ignored {not-json} before the payload
        {"items": [
          {"metadata": {"name": "pv-z", "creationTimestamp": "2026-02-03T04:05:06Z"},
           "spec": {"capacity": {"storage": "10Gi"}, "accessModes": ["ReadWriteOnce", "ReadWriteOnce"], "storageClassName": "fast",
                    "claimRef": {"namespace": "prod", "name": "data"}}, "status": {"phase": "Bound"}},
          {"metadata": {"name": "pv-a"},
           "spec": {"capacity": {"storage": "1e3"}, "accessModes": ["ReadWriteMany"]}, "status": {"phase": "Available"}},
          null
        ]}
        diagnostic after the payload
        """;

    private const string ClaimsFixture = """
        warning: API discovery note [ignored]
        {"items": [
          {"metadata": {"name": "db", "namespace": "prod", "creationTimestamp": "2026-03-04T05:06:07Z"},
           "spec": {"accessModes": ["ReadWriteOnce"], "storageClassName": "slow", "volumeName": "pv-db",
                    "resources": {"requests": {"storage": "1500Mi"}}},
           "status": {"phase": "Bound", "capacity": {"storage": "2Gi"}}},
          {"metadata": {"name": "pending", "namespace": "apps"},
           "spec": {"accessModes": ["ReadWriteOnce"], "storageClassName": "local-path",
                    "resources": {"requests": {"storage": "500Mi"}}}, "status": {"phase": "Pending"}}
        ]}
        """;

    private const string ClassesFixture = """
        {"items": [
          {"metadata": {"name": "local", "creationTimestamp": "2026-04-05T06:07:08Z",
                        "annotations": {"storageclass.kubernetes.io/is-default-class": "true"}},
           "provisioner": "rancher.io/local-path", "reclaimPolicy": "Retain", "volumeBindingMode": "WaitForFirstConsumer",
           "allowVolumeExpansion": "true"},
          {"metadata": {"name": "basic"}, "provisioner": "example.com/basic", "allowVolumeExpansion": false}
        ]}
        """;

    [Fact]
    public void StorageCommands_EnforceNamespaceScope()
    {
        string pvs = CommandBody(Kubectl.PersistentVolumes(), "K get ");
        string classes = CommandBody(Kubectl.StorageClasses(), "K get ");
        Assert.Contains("persistentvolumes -o json --request-timeout=15s", pvs);
        Assert.Contains("storageclasses -o json --request-timeout=15s", classes);
        Assert.DoesNotContain(" -n ", pvs);
        Assert.DoesNotContain(" -A ", pvs);
        Assert.DoesNotContain(" -n ", classes);
        Assert.DoesNotContain(" -A ", classes);

        string all = CommandBody(Kubectl.PersistentVolumeClaims("all"), "K get ");
        string one = CommandBody(Kubectl.PersistentVolumeClaims("prod"), "K get ");
        Assert.Contains("persistentvolumeclaims -A -o json --request-timeout=15s", all);
        Assert.DoesNotContain(" -n ", all);
        Assert.Contains("persistentvolumeclaims -n 'prod' -o json --request-timeout=15s", one);
        Assert.Throws<ArgumentException>(() => Kubectl.PersistentVolumeClaims("-bad"));
        Assert.Throws<ArgumentException>(() => Kubectl.PersistentVolumeClaims("bad/name"));
        Assert.Throws<ArgumentException>(() => Kubectl.PersistentVolumeClaims(""));
    }

    [Fact]
    public void PersistentVolumes_ParseNoisyJsonAndQuantities()
    {
        var volumes = K8sParser.ParsePersistentVolumes(VolumesFixture);
        Assert.Equal(["pv-a", "pv-z"], volumes.Select(v => v.Name).ToArray());

        K8sPersistentVolume volume = volumes[1];
        Assert.Equal("10Gi", volume.Capacity);
        Assert.Equal(10d * 1024 * 1024 * 1024, volume.CapacityBytes);
        Assert.Equal("10 GiB", volume.CapacityText);
        Assert.Equal(["ReadWriteOnce"], volume.AccessModes);
        Assert.Equal("Bound", volume.Phase);
        Assert.Equal("prod/data", volume.ClaimRef);
        Assert.Equal("fast", volume.StorageClass);
        Assert.Equal(new DateTimeOffset(2026, 2, 3, 4, 5, 6, TimeSpan.Zero), volume.Created);
        Assert.Equal(1000d, volumes[0].CapacityBytes);
    }

    [Fact]
    public void PersistentVolumeClaims_ParseCapacityFallbackAndBinding()
    {
        var claims = K8sParser.ParsePersistentVolumeClaims(ClaimsFixture);
        Assert.Equal(["pending", "db"], claims.Select(c => c.Name).ToArray());

        K8sPersistentVolumeClaim bound = claims[1];
        Assert.Equal("prod", bound.Namespace);
        Assert.Equal("2Gi", bound.Capacity);
        Assert.Equal(2d * 1024 * 1024 * 1024, bound.CapacityBytes);
        Assert.Equal(["ReadWriteOnce"], bound.AccessModes);
        Assert.Equal("Bound", bound.Phase);
        Assert.Equal("slow", bound.StorageClass);
        Assert.Equal("pv-db", bound.VolumeName);
        Assert.Equal(new DateTimeOffset(2026, 3, 4, 5, 6, 7, TimeSpan.Zero), bound.Created);

        K8sPersistentVolumeClaim pending = claims[0];
        Assert.Equal("500Mi", pending.Capacity);
        Assert.Equal(500d * 1024 * 1024, pending.CapacityBytes);
        Assert.Equal("Pending", pending.Phase);
        Assert.Equal("", pending.VolumeName);
    }

    [Fact]
    public void StorageClasses_ParseBindingExpansionAndCreation()
    {
        var classes = K8sParser.ParseStorageClasses(ClassesFixture);
        Assert.Equal(["basic", "local"], classes.Select(c => c.Name).ToArray());

        K8sStorageClass local = classes[1];
        Assert.Equal("rancher.io/local-path", local.Provisioner);
        Assert.Equal("Retain", local.ReclaimPolicy);
        Assert.Equal("WaitForFirstConsumer", local.BindingMode);
        Assert.True(local.AllowVolumeExpansion);
        Assert.True(local.IsDefault);
        Assert.Equal(new DateTimeOffset(2026, 4, 5, 6, 7, 8, TimeSpan.Zero), local.Created);

        Assert.Equal("Delete", classes[0].ReclaimPolicy);
        Assert.Equal("Immediate", classes[0].BindingMode);
        Assert.False(classes[0].AllowVolumeExpansion);
        Assert.False(classes[0].IsDefault);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("warning: no json here")]
    [InlineData("{\"items\": [")]
    [InlineData("{\"items\": [null, 7, {}]}")]
    public void Parsers_ReturnEmptyForMalformedInput(string? output)
    {
        Assert.Empty(K8sParser.ParsePersistentVolumes(output));
        Assert.Empty(K8sParser.ParsePersistentVolumeClaims(output));
        Assert.Empty(K8sParser.ParseStorageClasses(output));
        Assert.Empty(K8sParser.ParseHelmList(output));
        Assert.Empty(K8sParser.ParseHelmHistory(output));
        Assert.Empty(K8sParser.ParseEtcdSnapshots(output));
    }

    [Fact]
    public void HelmCommands_ValidateScopeNamesAndRevisions()
    {
        string history = Kubectl.HelmHistory("prod", "web");
        Assert.Contains("H history 'web' -n 'prod' -o json 2>&1", history);
        Assert.Throws<ArgumentException>(() => Kubectl.HelmHistory("all", "web"));
        Assert.Throws<ArgumentException>(() => Kubectl.HelmHistory("prod", "-web"));
        Assert.Throws<ArgumentException>(() => Kubectl.HelmHistory("prod", "bad release"));

        string values = Kubectl.HelmValues("prod", "web", revision: 3, all: true);
        Assert.Contains("H get values 'web' -n 'prod' --all --revision 3 -o yaml 2>&1", values);
        Assert.DoesNotContain("example-secret", values);
        Assert.Contains("helm \"$@\" </dev/null", Kubectl.HelmValues("prod", "web", elevation: PrivilegeEscalationMode.SudoPrompt));
        Assert.Throws<ArgumentException>(() => Kubectl.HelmValues("all", "web"));
        Assert.Throws<ArgumentOutOfRangeException>(() => Kubectl.HelmValues("prod", "web", revision: 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => Kubectl.HelmValues("prod", "web", revision: 10001));

        Assert.Contains("H rollback 'web' 1 -n 'prod' --wait --timeout 10m 2>&1", Kubectl.HelmRollback("prod", "web", 1));
        Assert.DoesNotContain("--revision", Kubectl.HelmRollback("prod", "web", 2));
        Assert.Contains("H rollback 'web' 10000 -n 'prod' --wait --timeout 10m 2>&1", Kubectl.HelmRollback("prod", "web", 10000));
        Assert.Throws<ArgumentOutOfRangeException>(() => Kubectl.HelmRollback("prod", "web", 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => Kubectl.HelmRollback("prod", "web", -1));
        Assert.Throws<ArgumentOutOfRangeException>(() => Kubectl.HelmRollback("prod", "web", 10001));
        Assert.Throws<ArgumentException>(() => Kubectl.HelmRollback("all", "web", 2));
        Assert.Throws<ArgumentException>(() => Kubectl.HelmRollback("prod", "bad release", 2));
    }

    [Fact]
    public void HelmHistory_ParsesNoisyJsonNewestFirst()
    {
        const string history = """
            warning: ignored {brace} before json
            [
              {"revision": 1, "updated": "2026-01-01T00:00:00Z", "status": "superseded", "chart": "web-1.0.0", "description": "Install complete", "app_version": "1.0.0"},
              {"revision": 3, "updated": "2026-01-03T00:00:00Z", "status": "deployed", "chart": "web-1.2.0", "description": "Upgrade complete", "app_version": "1.2.0"},
              {"revision": "9", "status": "malformed"}
            ]
            warning: trailing diagnostic
            """;
        var revisions = K8sParser.ParseHelmHistory(history);
        Assert.Equal([3, 1], revisions.Select(r => r.Revision).ToArray());
        Assert.Equal("deployed", revisions[0].Status);
        Assert.Equal("web-1.2.0", revisions[0].Chart);
        Assert.Equal("Upgrade complete", revisions[0].Description);
        Assert.Equal("1.2.0", revisions[0].AppVersion);
    }

    [Fact]
    public void HelmList_ParsesStringAndNumberRevisions()
    {
        const string list = """
            warning: ignored {not-json} before the payload
            [
              {"name": "web", "namespace": "prod", "revision": "4", "status": "deployed", "chart": "web-1.2.3", "updated": "2026-05-01T10:00:00Z"},
              {"name": "api", "namespace": "prod", "revision": 2, "status": "deployed", "chart": "api-2.0.0", "updated": "2026-05-02T10:00:00Z"},
              {"name": "worker", "namespace": "apps", "revision": "3", "status": "superseded", "chart": "worker-1.1.0", "updated": "2026-05-03T10:00:00Z"},
              {"name": "bad", "namespace": "prod", "revision": "not-a-revision"},
              {"name": "zero", "namespace": "prod", "revision": 0}
            ]
            """;
        var releases = K8sParser.ParseHelmList(list);
        Assert.Equal(["worker", "api", "web"], releases.Select(r => r.Name).ToArray());
        Assert.Equal(4, releases.Single(r => r.Name == "web").Revision);
        Assert.Equal(2, releases.Single(r => r.Name == "api").Revision);
        Assert.Equal("deployed", releases.Single(r => r.Name == "web").Status);
        Assert.Equal("web-1.2.3", releases.Single(r => r.Name == "web").Chart);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData("-snapshot")]
    [InlineData("a/b")]
    [InlineData("a\\b")]
    [InlineData("../snapshot")]
    [InlineData("snapshot name")]
    [InlineData("snapshot\nname")]
    [InlineData("snapshot..old")]
    public void SnapshotNameValidation_RejectsUnsafeBasenames(string? name)
    {
        Assert.Throws<ArgumentException>(() => EtcdSnapshot.ValidateName(name));
        Assert.Throws<ArgumentException>(() => Kubectl.ValidateSnapshotName(name));
        Assert.Throws<ArgumentException>(() => Kubectl.SaveEtcdSnapshot(name!));
    }

    [Fact]
    public void SnapshotNameValidation_AcceptsSafeBoundedNames()
    {
        Assert.Equal("snapshot.v1", EtcdSnapshot.ValidateName("snapshot.v1"));
        string longest = new('a', 64);
        Assert.Equal(longest, EtcdSnapshot.ValidateName(longest));
        Assert.Throws<ArgumentException>(() => EtcdSnapshot.ValidateName(new string('a', 65)));
        Assert.Contains("--name 'snapshot.v1'", Kubectl.SaveEtcdSnapshot("snapshot.v1"));
    }

    [Fact]
    public void SnapshotCommands_AreSeparateGuardedMutations()
    {
        string list = Kubectl.EtcdSnapshots();
        string save = Kubectl.SaveEtcdSnapshot("snapshot-2026");
        string prune = Kubectl.PruneEtcdSnapshots(5);
        Assert.Contains("E etcd-snapshot ls -o json 2>&1 || E etcd-snapshot ls 2>&1", list);
        Assert.Contains("E etcd-snapshot save --name 'snapshot-2026' 2>&1", save);
        Assert.Contains("E etcd-snapshot prune --name 'on-demand' --etcd-snapshot-retention 5 2>&1", prune);
        Assert.DoesNotContain(" --snapshot-retention ", prune);
        Assert.DoesNotContain("prune", save);
        Assert.DoesNotContain("save", prune);
        Assert.Contains("$SUDO k3s", Kubectl.EtcdSnapshots(PrivilegeEscalationMode.SudoNoPass));
        Assert.Throws<ArgumentOutOfRangeException>(() => Kubectl.PruneEtcdSnapshots(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => Kubectl.PruneEtcdSnapshots(-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => Kubectl.PruneEtcdSnapshots(10001));
    }

    [Fact]
    public void EtcdSnapshotParser_ReadsStructuredJsonAndOmitsSpecMetadata()
    {
        const string json = """
            warning: ignored {not-json} before the payload
            {
              "apiVersion": "k3s.cattle.io/v1",
              "kind": "ETCDSnapshotFileList",
              "items": [
                {
                  "metadata": {"name": "local-resource", "creationTimestamp": "2026-02-03T04:05:06Z"},
                  "spec": {"snapshotName": "on-demand-node-1",
                           "location": "file:///var/lib/rancher/k3s/server/db/snapshots/on-demand-node-1",
                           "metadata": {"note": "omit-spec-metadata"}},
                  "status": {"size": "4096", "creationTime": "2026-02-03T04:05:06Z", "readyToUse": true}
                },
                {
                  "metadata": {"name": "s3-resource"},
                  "spec": {"snapshotName": "on-demand-node-2",
                           "location": "s3://snapshots.example.com/opsdesk/on-demand-node-2",
                           "metadata": {"note": "omit-spec-metadata"}},
                  "status": {"size": "1M", "readyToUse": false, "error": {"time": "2026-03-04T05:06:07Z"}}
                },
                {"spec": {"snapshotName": "../unsafe"}, "status": {"creationTime": "2026-04-05T06:07:08Z"}},
                null,
                {"metadata": {"name": "resource-without-snapshot-name"}}
              ]
            }
            """;
        var snapshots = K8sParser.ParseEtcdSnapshots(json);
        Assert.Equal(["on-demand-node-2", "on-demand-node-1"], snapshots.Select(s => s.Name).ToArray());
        Assert.Equal(1_000_000, snapshots[0].Size);
        Assert.Equal("s3://snapshots.example.com/opsdesk/on-demand-node-2", snapshots[0].Location);
        Assert.Equal("failed", snapshots[0].Status);
        Assert.Equal(new DateTimeOffset(2026, 3, 4, 5, 6, 7, TimeSpan.Zero), snapshots[0].Created);
        Assert.Equal(4096, snapshots[1].Size);
        Assert.True(snapshots[1].IsReady);
        Assert.DoesNotContain("omit-spec-metadata", JsonSerializer.Serialize(snapshots));
    }

    [Fact]
    public void EtcdSnapshotParser_ReadsStatusTableWithNoise()
    {
        const string table = """
            WARNING: CLI warning before the table
            +----------------------+----------------------+---------+
            | NAME                 | CREATED              | STATUS  |
            +----------------------+----------------------+---------+
            | on-demand-b          | 2026-01-02T03:04:05Z | ready   |
            | etcd-snapshot-a      | 2026-01-03T04:05:06Z | failed  |
            | ../unsafe            | 2026-01-04T05:06:07Z | ready   |
            | on-demand-bad-date   | not-a-time           | ready   |
            +----------------------+----------------------+---------+
            warning: trailing diagnostic
            """;
        var snapshots = K8sParser.ParseEtcdSnapshots(table);
        Assert.Equal(["etcd-snapshot-a", "on-demand-b"], snapshots.Select(s => s.Name).ToArray());
        Assert.Equal("failed", snapshots[0].Status);
        Assert.False(snapshots[0].IsReady);
        Assert.Equal(new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero), snapshots[1].Created);
        Assert.True(snapshots[1].IsReady);
    }

    [Fact]
    public void EtcdSnapshotParser_ReadsLocationAndSizeTable()
    {
        const string table = """
            warning: ignored {"note":"table"} before the table
            Name                              Location                                                                   Size    Created
            on-demand-node-1                  s3://snapshots.example.com/opsdesk/on-demand-node-1                  5062688 2026-02-03T04:05:06Z
            on-demand-node-1                  file:///var/lib/rancher/k3s/server/db/snapshots/on-demand-node-1     4096    2026-02-03T04:05:06Z
            on-demand-truncated               2026-02-04T05:06:07Z
            """;
        var snapshots = K8sParser.ParseEtcdSnapshots(table);
        Assert.Equal(2, snapshots.Count);
        Assert.All(snapshots, s => Assert.Equal("ready", s.Status));
        EtcdSnapshot remote = Assert.Single(snapshots, s => s.Location.StartsWith("s3://", StringComparison.Ordinal));
        EtcdSnapshot local = Assert.Single(snapshots, s => s.Location.StartsWith("file://", StringComparison.Ordinal));
        Assert.Equal(5062688, remote.Size);
        Assert.Equal("s3://snapshots.example.com/opsdesk/on-demand-node-1", remote.Location);
        Assert.Equal(4096, local.Size);
        Assert.Equal("4 KiB", local.SizeText);
    }

    private static string CommandBody(string script, string marker)
    {
        int index = script.IndexOf(marker, StringComparison.Ordinal);
        Assert.True(index >= 0);
        return script[index..];
    }
}

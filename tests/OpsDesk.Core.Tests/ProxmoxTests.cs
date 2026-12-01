using OpsDesk.Core.Proxmox;
using Xunit;

namespace OpsDesk.Core.Tests;

public class ProxmoxTests
{
    private const string Resources = """
        [{"id":"node/pve","type":"node","node":"pve","status":"online","cpu":0.05,"maxcpu":20,"mem":6000,"maxmem":32000,"uptime":100},
         {"id":"qemu/101","type":"qemu","vmid":101,"name":"personal-01","node":"pve","status":"running","cpu":0.5,"maxcpu":4,"mem":8,"maxmem":16,"disk":0,"maxdisk":100,"uptime":50,"template":0},
         {"id":"lxc/200","type":"lxc","vmid":200,"name":"ct","node":"pve","status":"stopped","cpu":0,"maxcpu":1,"mem":0,"maxmem":512,"disk":1,"maxdisk":8,"uptime":0},
         {"id":"qemu/100","type":"qemu","vmid":100,"name":"windows11","node":"pve","status":"running","template":1},
         {"id":"storage/pve/local","type":"storage","storage":"local","node":"pve","plugintype":"dir","content":"iso,backup","disk":25,"maxdisk":100}]
        """;

    [Fact]
    public void Inventory_is_split_by_type_and_sorted()
    {
        var inv = ProxmoxParser.ParseInventory("warning: something\n" + Resources);
        Assert.Single(inv.Nodes);
        Assert.Equal([100, 101, 200], inv.Guests.Select(g => g.Vmid).ToArray());
        Assert.True(inv.Guests[0].IsTemplate);
        Assert.Equal(50, inv.Guests[1].CpuPercent);
        Assert.True(inv.Guests[2].IsLxc);
        Assert.Equal(25, inv.Storage[0].UsedPercent);
    }

    [Fact]
    public void Read_commands_are_elevated_when_requested()
    {
        Assert.Equal(ProxmoxCommands.Inventory, ProxmoxCommands.InventoryCommand());
        Assert.Contains("sudo -n", ProxmoxCommands.InventoryCommand(OpsDesk.Core.Models.PrivilegeEscalationMode.SudoNoPass));
        Assert.Contains("sudo -n", ProxmoxCommands.TasksCommand(OpsDesk.Core.Models.PrivilegeEscalationMode.SudoNoPass));
    }

    [Fact]
    public void Commands_use_the_right_tool_and_reject_bad_names()
    {
        var vm = new PveGuest(101, "a", "pve", "qemu", "running", 0, 1, 0, 0, 0, 0, 0, false);
        var ct = vm with { Vmid = 200, Type = "lxc" };
        Assert.StartsWith("pvesh create /nodes/pve/qemu/101/status/shutdown", ProxmoxCommands.Power(vm, "shutdown"));
        Assert.StartsWith("pvesh create /nodes/pve/lxc/200/status/start", ProxmoxCommands.Power(ct, "start"));
        Assert.Contains("--description 'it'\"'\"'s'", ProxmoxCommands.CreateSnapshot(vm, "pre-upgrade", "it's"));
        Assert.Throws<ArgumentException>(() => ProxmoxCommands.CreateSnapshot(vm, "bad name; rm -rf /", null));
        Assert.Throws<ArgumentException>(() => ProxmoxCommands.Power(vm, "destroy"));
    }

    [Fact]
    public void Snapshots_drop_the_current_pseudo_entry()
    {
        var snaps = ProxmoxParser.ParseSnapshots("""[{"name":"a","snaptime":1700000000,"description":"d"},{"name":"current","parent":"a"}]""");
        Assert.Equal("a", Assert.Single(snaps).Name);
    }
}

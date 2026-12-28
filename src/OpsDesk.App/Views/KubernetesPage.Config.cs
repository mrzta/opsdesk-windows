using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Kubernetes;

namespace OpsDesk.App.Views;

public sealed partial class KubernetesPage
{
    private void RenderConfig(
        HostCardViewModel host,
        string ns,
        CommandExecutionResult configMaps,
        CommandExecutionResult secrets,
        CommandExecutionResult roles,
        CommandExecutionResult clusterRoles,
        CommandExecutionResult roleBindings,
        CommandExecutionResult clusterRoleBindings,
        CommandExecutionResult podResources,
        CommandExecutionResult topPods,
        CommandExecutionResult kubeadmCerts,
        CommandExecutionResult k3sCerts,
        CommandExecutionResult fluxKustomizations,
        CommandExecutionResult fluxHelmReleases,
        CommandExecutionResult argoApplications)
    {
        ConfigPanel.Children.Clear();
        ConfigPanel.Children.Add(PageKit.Text(
            "Secret payloads are never fetched by the inventory. ConfigMap data and optional Secret inspection are separate quiet-only views. GitOps status uses projected fields, not inline values.",
            11, fg: PageKit.Muted));

        RenderConfigMaps(host, configMaps);
        RenderSecrets(host, secrets);
        RenderRbac(roles, clusterRoles, roleBindings, clusterRoleBindings);
        RenderPodResources(ns, podResources, topPods);
        RenderControlPlaneCertificates(kubeadmCerts, k3sCerts);
        RenderGitOps(fluxKustomizations, fluxHelmReleases, argoApplications);
    }

    private void RenderConfigMaps(HostCardViewModel host, CommandExecutionResult result)
    {
        AddConfigSection("ConfigMaps");
        if (!result.Success)
        {
            ConfigPanel.Children.Add(PageKit.Text("Could not read ConfigMaps: " + TrimCommandOutput(result.CombinedOutput), 12, fg: PageKit.Warn));
            return;
        }
        IReadOnlyList<K8sConfigMap> maps = K8sParser.ParseConfigMaps(result.StdOut);
        if (maps.Count == 0)
        {
            ConfigPanel.Children.Add(PageKit.Text("No ConfigMaps in this namespace.", 12, fg: PageKit.Muted));
            return;
        }
        foreach (K8sConfigMap map in maps.Take(250))
        {
            var body = new StackPanel { Spacing = 4 };
            body.Children.Add(PageKit.Text($"{map.Namespace}/{map.Name}", 13, true, wrap: false));
            body.Children.Add(PageKit.Text(
                (map.Keys.Count == 0 ? "No data keys." : "Keys: " + string.Join(", ", map.Keys)) + AgeText(map.CreationTime),
                11, fg: PageKit.Muted));
            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
            var view = SmallAction("View data (sensitive)");
            view.Click += (_, _) => UiSafe.Fire(ConfigMapDataAsync(host, map), "K8sConfigMapData");
            actions.Children.Add(view);
            body.Children.Add(HorizontalActions(actions));
            ConfigPanel.Children.Add(PageKit.Card(body));
        }
    }

    private void RenderSecrets(HostCardViewModel host, CommandExecutionResult result)
    {
        AddConfigSection("Secrets (metadata only)");
        if (!result.Success)
        {
            ConfigPanel.Children.Add(PageKit.Text("Could not read Secret metadata: " + TrimCommandOutput(result.CombinedOutput), 12, fg: PageKit.Warn));
            return;
        }
        IReadOnlyList<K8sSecretMetadata> secrets = K8sParser.ParseSecrets(result.StdOut);
        if (secrets.Count == 0)
        {
            ConfigPanel.Children.Add(PageKit.Text("No Secrets in this namespace.", 12, fg: PageKit.Muted));
            return;
        }
        foreach (K8sSecretMetadata secret in secrets.Take(300))
        {
            var body = new StackPanel { Spacing = 4 };
            body.Children.Add(PageKit.Text($"{secret.Namespace}/{secret.Name}", 13, true, wrap: false));
            body.Children.Add(PageKit.Text(
                $"{secret.Type} · {(secret.Keys.Count == 0 ? "no keys" : "keys " + string.Join(", ", secret.Keys))}{AgeText(secret.CreationTime)}",
                11, fg: PageKit.Muted));
            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
            var inspect = SmallAction("Inspect payload...");
            inspect.Click += (_, _) => UiSafe.Fire(SecretPayloadAsync(host, secret), "K8sSecretInspect");
            actions.Children.Add(inspect);
            body.Children.Add(HorizontalActions(actions));
            ConfigPanel.Children.Add(PageKit.Card(body));
        }
    }

    private void RenderRbac(
        CommandExecutionResult rolesResult,
        CommandExecutionResult clusterRolesResult,
        CommandExecutionResult roleBindingsResult,
        CommandExecutionResult clusterRoleBindingsResult)
    {
        AddConfigSection("RBAC");
        if (!rolesResult.Success || !clusterRolesResult.Success || !roleBindingsResult.Success || !clusterRoleBindingsResult.Success)
        {
            CommandExecutionResult failed = !rolesResult.Success ? rolesResult
                : !clusterRolesResult.Success ? clusterRolesResult
                : !roleBindingsResult.Success ? roleBindingsResult : clusterRoleBindingsResult;
            ConfigPanel.Children.Add(PageKit.Text("Could not read RBAC: " + TrimCommandOutput(failed.CombinedOutput), 12, fg: PageKit.Warn));
            return;
        }
        IReadOnlyList<K8sRole> roles = K8sParser.ParseRoles(rolesResult.StdOut);
        IReadOnlyList<K8sClusterRole> clusterRoles = K8sParser.ParseClusterRoles(clusterRolesResult.StdOut);
        IReadOnlyList<K8sRoleBinding> bindings = K8sParser.ParseRoleBindings(roleBindingsResult.StdOut);
        IReadOnlyList<K8sClusterRoleBinding> clusterBindings = K8sParser.ParseClusterRoleBindings(clusterRoleBindingsResult.StdOut);
        ConfigPanel.Children.Add(PageKit.Text(
            $"{roles.Count} Role(s) · {clusterRoles.Count} ClusterRole(s) · {bindings.Count} RoleBinding(s) · {clusterBindings.Count} ClusterRoleBinding(s)",
            11, fg: PageKit.Muted));
        foreach (K8sRole role in roles.Take(150))
        {
            var body = new StackPanel { Spacing = 3 };
            body.Children.Add(PageKit.Text($"Role {role.Namespace}/{role.Name}", 12, true, wrap: false));
            body.Children.Add(PageKit.Text(RulesText(role.Rules), 11, fg: PageKit.Muted));
            ConfigPanel.Children.Add(PageKit.Card(body));
        }
        foreach (K8sClusterRole role in clusterRoles.Take(150))
        {
            var body = new StackPanel { Spacing = 3 };
            body.Children.Add(PageKit.Text($"ClusterRole {role.Name}", 12, true, wrap: false));
            body.Children.Add(PageKit.Text(RulesText(role.Rules), 11, fg: PageKit.Muted));
            ConfigPanel.Children.Add(PageKit.Card(body));
        }
        foreach (K8sRoleBinding binding in bindings.Take(150))
        {
            var body = new StackPanel { Spacing = 3 };
            body.Children.Add(PageKit.Text($"RoleBinding {binding.Namespace}/{binding.Name}", 12, true, wrap: false));
            body.Children.Add(PageKit.Text(BindingText(binding.RoleRef, binding.Subjects), 11, fg: PageKit.Muted));
            ConfigPanel.Children.Add(PageKit.Card(body));
        }
        foreach (K8sClusterRoleBinding binding in clusterBindings.Take(150))
        {
            var body = new StackPanel { Spacing = 3 };
            body.Children.Add(PageKit.Text($"ClusterRoleBinding {binding.Name}", 12, true, wrap: false));
            body.Children.Add(PageKit.Text(BindingText(binding.RoleRef, binding.Subjects), 11, fg: PageKit.Muted));
            ConfigPanel.Children.Add(PageKit.Card(body));
        }
    }

    private void RenderPodResources(string ns, CommandExecutionResult resources, CommandExecutionResult top)
    {
        AddConfigSection("Pod resources and live usage");
        if (!resources.Success)
        {
            ConfigPanel.Children.Add(PageKit.Text("Could not read pod resources: " + TrimCommandOutput(resources.CombinedOutput), 12, fg: PageKit.Warn));
            return;
        }
        IReadOnlyList<K8sPodUsage> usage = ResourceUsageParser.ParseTopPods(top.StdOut, ns == "all" ? null : ns);
        IReadOnlyList<K8sPodResourceUsage> pods = ResourceUsageParser.Join(resources.StdOut, usage);
        if (pods.Count == 0)
        {
            ConfigPanel.Children.Add(PageKit.Text("No pods in this namespace.", 12, fg: PageKit.Muted));
            return;
        }
        if (!top.Success)
            ConfigPanel.Children.Add(PageKit.Text("Live metrics unavailable: " + TrimCommandOutput(top.CombinedOutput), 11, fg: PageKit.Warn));
        foreach (K8sPodResourceUsage pod in pods.OrderBy(p => p.CpuOverLimit || p.MemoryOverLimit ? 0 : 1).ThenBy(p => p.MemoryUnknown ? 1 : 0).Take(250))
        {
            var body = new StackPanel { Spacing = 3 };
            body.Children.Add(PageKit.Text($"{pod.Namespace}/{pod.Name}", 12, true, wrap: false));
            body.Children.Add(PageKit.Text(
                $"CPU {pod.CpuUsageText} / limit {(pod.CpuLimit.HasValue ? K8sQuantity.FormatCpu(pod.CpuLimit.Value) : "unset")} · memory {pod.MemoryUsageText} / limit {(pod.MemoryLimit.HasValue ? K8sQuantity.FormatBytes(pod.MemoryLimit.Value) : "unset")}",
                11, fg: pod.CpuOverLimit || pod.MemoryOverLimit ? PageKit.Bad : pod.Unknown ? PageKit.Warn : PageKit.Muted));
            ConfigPanel.Children.Add(PageKit.Card(body));
        }
    }

    private void RenderControlPlaneCertificates(CommandExecutionResult kubeadm, CommandExecutionResult k3s)
    {
        AddConfigSection("Control-plane certificate expiry");
        K8sCertificateProbe kubeadmProbe = CertificateExpirationParser.ParseProbe(kubeadm.StdOut, "kubeadm");
        K8sCertificateProbe k3sProbe = CertificateExpirationParser.ParseProbe(k3s.StdOut, "openssl");
        if (kubeadmProbe.Certificates.Count == 0 && k3sProbe.Certificates.Count == 0)
        {
            string message = kubeadmProbe.Message ?? k3sProbe.Message ?? "No control-plane certificate expiry data was reported.";
            ConfigPanel.Children.Add(PageKit.Text(message, 12, fg: PageKit.Muted));
            return;
        }
        foreach (K8sCertificateExpiration certificate in kubeadmProbe.Certificates.Concat(k3sProbe.Certificates).OrderBy(c => c.Remaining).Take(200))
        {
            var body = new StackPanel { Spacing = 3 };
            body.Children.Add(PageKit.Text(certificate.Name, 12, true, wrap: false));
            var brush = certificate.Urgency switch
            {
                CertificateUrgency.Expired or CertificateUrgency.Critical => PageKit.Bad,
                CertificateUrgency.Warning => PageKit.Warn,
                CertificateUrgency.Healthy => PageKit.Good,
                _ => PageKit.Muted
            };
            body.Children.Add(PageKit.Text(
                $"{certificate.Urgency} · {(certificate.Expires?.ToLocalTime().ToString("yyyy-MM-dd HH:mm") ?? "unknown expiry")} · {certificate.ResidualText}",
                11, fg: brush));
            ConfigPanel.Children.Add(PageKit.Card(body));
        }
    }

    private void RenderGitOps(
        CommandExecutionResult kustomizations,
        CommandExecutionResult helmReleases,
        CommandExecutionResult applications)
    {
        AddConfigSection("GitOps (Flux, Argo CD)");
        bool fluxMissing = IsMissingResource(kustomizations.CombinedOutput) || IsMissingResource(helmReleases.CombinedOutput);
        bool argoMissing = IsMissingResource(applications.CombinedOutput);
        if (fluxMissing)
        {
            ConfigPanel.Children.Add(PageKit.Text("Flux CRDs are not installed.", 11, fg: PageKit.Muted));
        }
        else if (!kustomizations.Success || !helmReleases.Success)
        {
            CommandExecutionResult failed = !kustomizations.Success ? kustomizations : helmReleases;
            ConfigPanel.Children.Add(PageKit.Text("Could not read Flux: " + TrimCommandOutput(failed.CombinedOutput), 11, fg: PageKit.Warn));
        }
        else
        {
            foreach (FluxKustomization item in GitOpsParser.ParseKustomizations(kustomizations.StdOut).Take(200))
                ConfigPanel.Children.Add(GitOpsCard("Flux Kustomization", item.Namespace, item.Name, item.Ready, item.Suspended, item.Revision, item.Message));
            foreach (FluxHelmRelease item in GitOpsParser.ParseHelmReleases(helmReleases.StdOut).Take(200))
                ConfigPanel.Children.Add(GitOpsCard("Flux HelmRelease", item.Namespace, item.Name, item.Ready, item.Suspended, item.Revision, item.Message));
        }
        if (argoMissing)
        {
            ConfigPanel.Children.Add(PageKit.Text("Argo CD CRDs are not installed.", 11, fg: PageKit.Muted));
        }
        else if (!applications.Success)
        {
            ConfigPanel.Children.Add(PageKit.Text("Could not read Argo CD: " + TrimCommandOutput(applications.CombinedOutput), 11, fg: PageKit.Warn));
        }
        else
        {
            foreach (ArgoApplication item in GitOpsParser.ParseApplications(applications.StdOut).Take(200))
            {
                var body = new StackPanel { Spacing = 3 };
                body.Children.Add(PageKit.Text($"ArgoCD Application {item.Namespace}/{item.Name}", 12, true, wrap: false));
                body.Children.Add(PageKit.Text(
                    $"sync {item.Sync} · health {item.Health} · drift {(item.Drifted?.ToString() ?? "unknown")} · {(item.Suspended ? "suspended" : "active")}",
                    11, fg: item.Ready == true ? PageKit.Good : item.Ready == false ? PageKit.Warn : PageKit.Muted));
                if (item.Revision.Length > 0) body.Children.Add(PageKit.Text(item.Revision, 11, fg: PageKit.Muted));
                if (item.Message.Length > 0) body.Children.Add(PageKit.Text(item.Message, 11, fg: PageKit.Muted));
                ConfigPanel.Children.Add(PageKit.Card(body));
            }
        }
    }

    private async Task ConfigMapDataAsync(HostCardViewModel host, K8sConfigMap map)
    {
        string raw = Kubectl.ConfigMapDataQuiet(map.Namespace, map.Name);
        await ShowQuietOutputAsync($"ConfigMap data (sensitive) - {map.Namespace}/{map.Name}", host, raw, 45);
    }

    private async Task SecretPayloadAsync(HostCardViewModel host, K8sSecretMetadata secret)
    {
        string raw = Kubectl.SecretPayloadInspectQuiet(secret.Namespace, secret.Name);
        string elevated = Kubectl.SecretPayloadInspectQuiet(secret.Namespace, secret.Name, host.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Inspect Secret {secret.Namespace}/{secret.Name}?",
                "This displays sensitive payload data on screen. The command runs quietly and is not written to Activity or application logs.",
                elevated, "Inspect quietly", true))
            return;
        await ShowQuietOutputAsync($"Secret payload (sensitive) - {secret.Namespace}/{secret.Name}", host, raw, 45);
    }

    private static Border GitOpsCard(string kind, string ns, string name, bool? ready, bool suspended, string revision, string message)
    {
        var body = new StackPanel { Spacing = 3 };
        body.Children.Add(PageKit.Text($"{kind} {ns}/{name}", 12, true, wrap: false));
        body.Children.Add(PageKit.Text(
            $"{(ready?.ToString() ?? "unknown")} · {(suspended ? "suspended" : "active")}",
            11, fg: ready == true ? PageKit.Good : ready == false ? PageKit.Warn : PageKit.Muted));
        if (revision.Length > 0) body.Children.Add(PageKit.Text(revision, 11, fg: PageKit.Muted));
        if (message.Length > 0) body.Children.Add(PageKit.Text(message, 11, fg: PageKit.Muted));
        return PageKit.Card(body);
    }

    private static string RulesText(IReadOnlyList<K8sPolicyRule> rules)
    {
        if (rules.Count == 0) return "No rules.";
        return string.Join(" · ", rules.Take(8).Select(r =>
            $"{(r.Verbs.Count > 0 ? string.Join(",", r.Verbs) : "no verbs")} {(r.Resources.Count > 0 ? string.Join(",", r.Resources) : r.NonResourceUrls.Count > 0 ? string.Join(",", r.NonResourceUrls) : "no resources")}"));
    }

    private static string BindingText(K8sRoleRef? role, IReadOnlyList<K8sRbacSubject> subjects)
    {
        string roleText = role is null ? "no roleRef" : $"{role.Kind}/{role.Name}";
        string subjectText = subjects.Count == 0 ? "no subjects" : string.Join(", ", subjects.Select(s => $"{s.Kind}:{s.Name}"));
        return roleText + " · " + subjectText;
    }

    private static string AgeText(DateTimeOffset? created) =>
        created is null ? "" : $" · created {created.Value.ToLocalTime():yyyy-MM-dd}";

    private void AddConfigSection(string title) =>
        ConfigPanel.Children.Add(PageKit.Text(title, 11, true, PageKit.Muted, wrap: false));
}

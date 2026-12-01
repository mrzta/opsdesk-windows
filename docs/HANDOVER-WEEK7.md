# Week 7 handover - Kubernetes networking, storage, Helm, GitOps and hygiene

## Status

Week 7 is implemented on `main` and folded into the existing `KubernetesPage`. The page now uses five tabs:

1. Overview - cluster, nodes and warning events.
2. Workloads - pods, guarded workload actions, CronJobs and port-forward.
3. Networking - Services, Endpoints, Ingresses, Gateway API routes and cert-manager.
4. Storage & Helm - PV/PVC/StorageClass, Helm and k3s etcd snapshots.
5. Config & GitOps - ConfigMaps, Secret metadata, RBAC, pod resources, certificate expiry and GitOps status.

The roadmap checkbox update is in `AGENTS.md`. Week 8 (databases/caches and backup verification) is next.

## Core files

- `Kubernetes.cs` - existing kubectl resolver, elevation, validators and Week 6 commands; `Kubectl` and `K8sParser` are now partial.
- `K8sJson.cs` - warning/trailing-diagnostic tolerant JSON extraction and shared JSON helpers.
- `K8sQuantity.cs` - Kubernetes CPU/memory/storage quantity parsing and formatting.
- `Networking.cs` - Service/Endpoint/Ingress/Gateway/GatewayClass/HTTPRoute/GRPCRoute/TLSRoute/TCPRoute/UDPRoute and cert-manager models, commands and parsers.
- `Storage.cs` - PV, PVC and StorageClass models, commands and parsers.
- `Helm.cs` - Helm history, quiet values and guarded rollback; `ParseHelmList` accepts string or numeric revisions.
- `Etcd.cs` - k3s etcd snapshot JSON listing with legacy table fallback, safe save and separate guarded prune.
- `Configuration.cs` - ConfigMap metadata, Secret metadata-only projection, quiet ConfigMap data and optional quiet Secret inspection.
- `Rbac.cs` - Role, ClusterRole, RoleBinding and ClusterRoleBinding models/parsers.
- `ResourceUsage.cs` - projected pod resource specs, `kubectl top pods` parsing and a pure join with nullable live metrics.
- `Certificates.cs` - kubeadm JSON/text and k3s/OpenSSL certificate expiry parsing with urgency.
- `GitOps.cs` - status-only JSONPath projections and Flux/ArgoCD parsers; inline values, patches and source parameters are omitted.

## App files

- `KubernetesPage.xaml` - Pivot tab layout, global host/namespace controls and 1100px content cap.
- `KubernetesPage.xaml.cs` - generation-safe refresh, lazy per-tab command sets and tab selection handling.
- `KubernetesPage.Networking.cs` - network/cert-manager cards, Describe, Service port-forward, hostname import to Certificates/Monitors.
- `KubernetesPage.Storage.cs` - storage cards, Helm history/values/diff/rollback, etcd save/prune.
- `KubernetesPage.Config.cs` - ConfigMap/Secret/RBAC/resource/certificate/GitOps cards and quiet sensitive views.
- `KubernetesRouteImporter.cs` - validated, deduplicated HTTP and certificate monitor imports; wildcard, loopback and link-local targets are skipped.

## Safety guarantees

- All inventory commands are read-only. Helm rollback and etcd save/prune are separate guarded actions using `ConfirmScriptAsync` with the exact elevated script.
- Secret inventory never accepts full Secret JSON and never models payload values. The default command projects only namespace, name, type, key names and creation time.
- ConfigMap data and optional Secret payload inspection use quiet execution and are never sent through Activity/AppLog command logging.
- cert-manager uses projected columns; full specs are not fetched because keystores can contain literal passwords.
- GitOps uses tagged JSONPath projections; Flux values/postBuild/patches and Argo source/Helm parameters are excluded.
- Pod resource inventory uses a JSON-lines projection containing only identity and regular-container requests/limits.
- Optional CRDs/commands produce explicit not-installed or warning states rather than fake empty success.
- Helm values and diffs are labeled sensitive, bounded and displayed only in local quiet dialogs.
- Snapshot names and Helm revisions are strictly validated. Save and prune are never combined.

## Important command notes

- New kubectl reads use `--request-timeout=15s`.
- Helm rollback uses `--wait --timeout 10m`; the UI preflights history and rejects the current or missing revision.
- k3s prune uses `--etcd-snapshot-retention`; the UI warns that prefix pruning is irreversible and may affect S3.
- cert-manager readiness uses `custom-columns` with a Ready-condition filter.
- Gateway API core resources are queried together; optional non-HTTP route kinds are queried separately so a missing kind does not hide Gateways/HTTPRoutes.
- kubeadm certificate expiry tries `-o json` first and falls back to the text table.

## Validation

- Core tests: 1078 passed.
- Kubernetes-focused tests: 117 passed.
- Release solution build: 0 warnings / 0 errors.
- CI security analyzers (`AnalysisModeSecurity=All`, warnings as errors): 0 warnings / 0 errors for Core and App.
- Secret scan: clean.
- NuGet vulnerability scan: no vulnerable packages.
- UI smoke: 22/22 passed on the published v2.1.17 build, including Kubernetes navigation and all five tabs at 900x600. The separate Ctrl+K physical-keyboard test is excluded in this harness because Windows denies `SendInput`; it is unrelated to the Kubernetes changes.

## Live verification boundary

No mutating action was run against a real cluster. The implementation is gated by unit tests, Release/security builds and UI smoke tests. A real k3s read-only walkthrough is still recommended before using Helm rollback or etcd save/prune on production.

## Follow-ups

- Week 6 optional multi-cluster `~/.kube/config` context importer and automatic API-server tunnel remain open.
- Longhorn/local-path health currently shows phase, class and provisioner; CSI-specific Longhorn CRD health can be added later.
- Gateway API ReferenceGrant/BackendTLSPolicy inventory is not included; Gateway, GatewayClass, HTTPRoute, GRPCRoute, TLSRoute, TCPRoute and UDPRoute are covered.
- Control-plane certificate expiry is color-coded in the page; a fleet-wide scheduled alert evaluator is separate future work.
- Week 8: agentless database/cache posture and end-to-end backup verification.

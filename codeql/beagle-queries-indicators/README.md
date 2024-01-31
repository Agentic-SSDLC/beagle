CodeQL Indicators
=================

Various indicators to get a feel for what the operator is doing.

[Link to main doc](https://docs.google.com/document/d/1DWQynyVVI73DU4ECphuNygovAg4OXafNxH5qEJ6Mp20/edit#heading=h.c1qbeye1hj61)

The `*_simple.ql` queries are quicker and don't try to resolve things, they are
mostly useful for false negative diagnosis (aka "some results are missing").

# Kubernetes Resources Interactions

[Builder](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/builder#Builder):

- [X] `For()`, `Owns()`, `Watches()`, and `WatchesMetadata()`: [`K8sControllerBuilderWatches.ql`](codeql/beagle-queries-indicators/ql/K8sControllerBuilderWatches.ql) (WatchesRawSource is **Not implemented**)
- [X] `Named()`: [`K8sControllerBuilderNamed.ql`](codeql/beagle-queries-indicators/ql/K8sControllerBuilderNamed.ql)
- [ ] Event Filter for resources: **Not implemented** The predicate can be
      passed 3 ways: structure literal, variable, or result from a function
      call. I can only reasonably get the info back to the user for the
      structure literal. So let's just not implement it altogether.

[WebhookBuilder](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/builder#WebhookBuilder):

- [X] `For()`: [`K8sControllerBuilderWebhooks.ql`](codeql/beagle-queries-indicators/ql/K8sControllerBuilderWebhooks.ql)
- [ ] `WithValidator()`, `WithDefaulter()`: **Not implemented** (was removed, little upside)

[Controller](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/controller#Controller):

- [X] `Watch()`: [`K8sControllerWatch.ql`](codeql/beagle-queries-indicators/ql/K8sControllerWatch.ql)
- [X] `New()`: [`K8sControllerNew.ql`](codeql/beagle-queries-indicators/ql/K8sControllerNew.ql) [`K8sControllerNew_with_name.ql`](codeql/beagle-queries-indicators/ql/K8sControllerNew_with_name.ql)

[OpenShift library-go](https://pkg.go.dev/github.com/openshift/library-go) (contains many wrappers):
- [X] [`pkg/operator/resource/resourceapply.Apply*()`, `Delete*()`, and `Sync*()`](codeql/beagle-queries-indicators/ql/OpenShiftLibraryGoApplyFunctions.ql)

Other:
- [X] Potentially security relevant string literals: [`InterestingStringLiterals.ql`](codeql/beagle-queries-indicators/ql/InterestingStringLiterals.ql)
- [X] Kubernetes Controller Client operations (read/update/write) on resources: [`K8sControllerClientOps.ql`](codeql/beagle-queries-indicators/ql/K8sControllerClientOps.ql)
- [X] Manager `Add(Runnable)`: [`K8sControllerManagerAdd.ql`](codeql/beagle-queries-indicators/ql/K8sControllerManagerAdd.ql)
- [X] Kubernetes client-go Informers: [`K8sClientInformer.ql`](codeql/beagle-queries-indicators/ql/K8sClientInformer.ql)
- [X] Kubernetes client-go API access: [`K8sClientOps.ql`](codeql/beagle-queries-indicators/ql/K8sClientOps.ql)
- [ ] **Difficult** Namespace information for manipulated K8S resources
- [ ] Resources sent to the Reconcile method ?

# Namespace Scoping (Cache Flooding)

Detection of [anti-patterns that cause Kubernetes operator vulnerabilities](https://developers.redhat.com/articles/2026/07/06/5-anti-patterns-cause-kubernetes-operator-vulnerabilities),
focused on operators listening for resource changes in all namespaces.

Manager-level detection:

- [X] `manager.New()` without `cache.Options.DefaultNamespaces`: [`K8sControllerManagerNoDefaultNamespaces.ql`](codeql/beagle-queries-indicators/ql/K8sControllerManagerNoDefaultNamespaces.ql)
  Uses taint tracking from `manager.Options` struct literals to `manager.New()`
  arg 1. Also catches zero-value `var opts manager.Options` declarations where
  no struct literal exists. Covers anti-pattern #4 from the article.

Watch-level detection:

- [X] `For()`/`Owns()`/`Watches()`/`WatchesMetadata()` connected to unscoped managers: [`K8sControllerBuilderWatchesClusterWide.ql`](codeql/beagle-queries-indicators/ql/K8sControllerBuilderWatchesClusterWide.ql)
  Taint tracking from unscoped `manager.Options` through `manager.New()` →
  `ControllerManagedBy()` → builder chain → watch operation. Reports each
  resource type being watched cluster-wide. Includes zero-value fallback for
  managers with no struct literal origin.

Not yet covered from the article:

- [ ] Anti-pattern #1: Predicates/EventFilter don't filter cache
- [ ] Anti-pattern #2: `DisableFor` doesn't affect controller builder informers
- [ ] Anti-pattern #3: Invisible informer from `client.Get()` (most dangerous — silent cluster-wide informer creation)
- [ ] Anti-pattern #5: Typed/unstructured cache mismatch

# Security

- [X] Command Execution: [`SystemCommandExecution.ql`](codeql/beagle-queries-indicators/ql/SystemCommandExecution.ql)
- [X] AWS Interactions (load client configuration, create sessions, or use an aws service): [`AwsInteraction.ql`](codeql/beagle-queries-indicators/ql/AwsInteraction.ql)
- [X] Kubernetes ClientCmd new client from configuration: [`KubernetesClientCmd.ql`](codeql/beagle-queries-indicators/ql/KubernetesClientCmd.ql)
- [X] File system access: [`FileOperations.ql`](codeql/beagle-queries-indicators/ql/FileOperations.ql)
- [X] Operators Templating: [`OperatorsProcessTemplate.ql`](codeql/beagle-queries-indicators/ql/OperatorsProcessTemplate.ql)
- [X] Standalone HTTP requests: [`HttpClientRequest.ql`](codeql/beagle-queries-indicators/ql/HttpClientRequest.ql)
- [X] HTTP Handlers: [`HttpHandlers.ql`](codeql/beagle-queries-indicators/ql/HttpHandlers.ql)
- [X] HTTP Servers: [`HttpServers.ql`](codeql/beagle-queries-indicators/ql/HttpServers.ql)
- [X] Other listening sockets (raw TCP, UDP): [`NetworkListeners.ql`](codeql/beagle-queries-indicators/ql/NetworkListeners.ql)
- [X] SQL sinks: [`DangerousSQLFunctions.ql`](codeql/beagle-queries-indicators/ql/DangerousSQLFunctions.ql)

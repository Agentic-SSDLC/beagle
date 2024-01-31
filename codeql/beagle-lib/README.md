CodeQL Beagle Lib
=================

Provides utilities, models, and custom flows to support "indicators" and
"security" queries. If it isn't a query, this is probably the home for it.

Kubernetes Controllers:

- [K8sController.qll](codeql/beagle-lib/K8sController.qll) — controller builder watch operations (`For`, `Owns`, `Watches`, `WatchesMetadata`), webhook builder
- [K8sControllerClient.qll](codeql/beagle-lib/K8sControllerClient.qll) — controller-runtime client operations
- [K8sControllerReconciler.qll](codeql/beagle-lib/K8sControllerReconciler.qll) — reconciler implementations
- [K8sControllerRuntime.qll](codeql/beagle-lib/K8sControllerRuntime.qll) — `Manager` module (`NewManager`, `ControllerManagedBy`), `callsThroughAlias` for resolving variable aliases like `var NewManager = manager.New`

Custom Flows:

- [`FileWriteReadFlow`](codeql/beagle-lib/CustomFlows.qll) Crude flow to model content written to a file and later (1) read from the same file or (2) passed to another function through by filename.

Utils:

- [`callNodeToFuncDef`](codeql/beagle-lib/Utils.qll) Returns a `FuncDef` instance from a `DataFlow::CallNode`, useful for pretty-printing.
- [`getTypeAutoDereference`](codeql/beagle-lib/Utils.qll) Resolves pointer types to their base type for display in results.

Model-as-Data (MaD):

- [Kubernetes ClientCmd](codeql/beagle-lib/ext/k8s.io.client-go.tools.clientcmd.model.yml)
- [Kubernetes REST Client](codeql/beagle-lib/ext/k8s.io.client-go.rest.request.model.yml)
- [Kubernetes Controller Client](codeql/beagle-lib/ext/sigs.k8s.io.controller-runtime.pkg.client.model.yml)
- [Kubernetes Controller Source](codeql/beagle-lib/ext/sigs.k8s.io.controller-runtime.pkg.source.model.yml)
- [Operator utils template operations (vulnerable)](codeql/beagle-lib/ext/github.com.redhat-cop.operator-utils.pkg.util.templates.model.yml)

Other:

- [`InterestingStrings::KubernetesAuthImpersonation`](codeql/beagle-lib/InterestingStrings.qll) Abstract class for `StringLit` holding possibly interesting strings.
- [Modeled functions that interact with AWS services or sessions creation](codeql/beagle-lib/AwsClient.qll)
- [K8sClient.qll](codeql/beagle-lib/K8sClient.qll) Classes for all Kubernetes clients (read, write, both). **Does not support webhooks**
- [Fixtures.qll](codeql/beagle-lib/Fixtures.qll) Simple fixtures for CodeQL limitations or to take shortcuts in modeling queries.

# Run tests

```
export GOTOOLCHAIN=go1.22.0
codeql test run .
```


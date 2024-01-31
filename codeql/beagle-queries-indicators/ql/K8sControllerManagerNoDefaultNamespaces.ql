/**
 * @name Kubernetes Controller Manager without cache.DefaultNamespaces
 * @description [BETA] A controller Manager created without `cache.Options.DefaultNamespaces` will have all
 *              its informers watch every namespace in the cluster. This makes the operator vulnerable
 *              to cache flooding: any user with the `edit` ClusterRole in any namespace can create
 *              large objects to OOM-kill the operator.
 *              See https://developers.redhat.com/articles/2026/07/06/5-anti-patterns-cause-kubernetes-operator-vulnerabilities
 * @kind problem
 * @problem.severity warning
 * @tags beta
 * @id go/beagle-queries-indicator/kubernetes-controller-manager-no-default-namespaces
 */

import go
import beagle

/**
 * Holds if a `cache.Options` struct literal has `DefaultNamespaces` set.
 */
private predicate cacheOptionsHasDefaultNamespaces(StructLit sl) {
  sl.getType()
      .hasQualifiedName("sigs.k8s.io/controller-runtime/pkg/cache", "Options") and
  exists(int i | sl.getKey(i).(Ident).getName() = "DefaultNamespaces")
}

/**
 * Holds if a `manager.Options` struct literal has `Cache.DefaultNamespaces` set.
 */
private predicate managerOptionsHasDefaultNamespaces(StructLit mgrOpts) {
  mgrOpts.getType()
      .hasQualifiedName("sigs.k8s.io/controller-runtime/pkg/manager", "Options") and
  exists(int i |
    mgrOpts.getKey(i).(Ident).getName() = "Cache" and
    cacheOptionsHasDefaultNamespaces(mgrOpts.getValue(i))
  )
}

/**
 * Holds if `node` is a `manager.Options` struct literal without `DefaultNamespaces`.
 */
private predicate isUnscopedStructLiteral(DataFlow::Node node) {
  exists(StructLit sl |
    sl = node.asExpr() and
    sl.getType()
        .hasQualifiedName("sigs.k8s.io/controller-runtime/pkg/manager", "Options") and
    not managerOptionsHasDefaultNamespaces(sl)
  )
}

/**
 * Holds if a `manager.New()` call receives options that are NOT traceable to any
 * `manager.Options` struct literal (e.g. `var opts manager.Options` with no initializer).
 */
private predicate hasNoOptionsStructLiteral(Manager::NewManager newMgr) {
  newMgr.getArgument(1).getType()
      .hasQualifiedName("sigs.k8s.io/controller-runtime/pkg/manager", "Options") and
  not ManagerOptionsFlow::flowTo(newMgr.getArgument(1))
}

/**
 * Flow from `manager.Options` struct literals to `manager.New()` second argument.
 */
private module ManagerOptionsToNewConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(StructLit sl |
      sl = node.asExpr() and
      sl.getType()
          .hasQualifiedName("sigs.k8s.io/controller-runtime/pkg/manager", "Options")
    )
  }

  predicate isSink(DataFlow::Node node) {
    exists(Manager::NewManager newMgr |
      node = newMgr.getArgument(1)
    )
  }
}

private module ManagerOptionsFlow = TaintTracking::Global<ManagerOptionsToNewConfig>;

from Manager::NewManager newMgr, FuncDef fdef
where
  fdef = callNodeToFuncDef(newMgr) and
  (
    exists(DataFlow::Node source |
      ManagerOptionsFlow::flow(source, newMgr.getArgument(1)) and
      isUnscopedStructLiteral(source)
    )
    or
    hasNoOptionsStructLiteral(newMgr)
  )
select newMgr,
  "Manager created without cache.DefaultNamespaces in $@, all informers watch every namespace",
  fdef, fdef.getName() + "()"

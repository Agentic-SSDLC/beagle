/**
 * @name Kubernetes Controller Builder watch operations without namespace scoping
 * @description [BETA] `For()`, `Owns()`, and `Watches()` calls create informers that watch every namespace
 *              when the associated Manager has no `cache.Options.DefaultNamespaces` configured.
 *              This makes the operator vulnerable to cache flooding via OOM attacks.
 *              See https://developers.redhat.com/articles/2026/07/06/5-anti-patterns-cause-kubernetes-operator-vulnerabilities
 * @kind problem
 * @problem.severity warning
 * @tags beta
 * @id go/beagle-queries-indicator/kubernetes-controller-builder-watches-cluster-wide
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
 * Flow from UNSCOPED `manager.Options` struct literals through `manager.New()` ->
 * `ControllerManagedBy()` -> builder chain -> watch receiver.
 */
private module UnscopedWatchConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(StructLit sl |
      sl = node.asExpr() and
      sl.getType()
          .hasQualifiedName("sigs.k8s.io/controller-runtime/pkg/manager", "Options") and
      not managerOptionsHasDefaultNamespaces(sl)
    )
  }

  predicate isSink(DataFlow::Node node) {
    exists(K8sController::ResourceWatchOperation watch |
      not watch instanceof K8sController::WebhookResourceWatchOperation and
      node = watch.getReceiver()
    )
  }

  predicate isAdditionalFlowStep(DataFlow::Node pred, DataFlow::Node succ) {
    exists(Manager::NewManager newMgr |
      pred = newMgr.getArgument(1) and
      succ = newMgr.getResult(0)
    )
    or
    exists(Manager::ControllerManagedBy cmb |
      pred = cmb.getArgument(0) and
      succ = cmb.getResult(0)
    )
    or
    exists(DataFlow::MethodCallNode call |
      call.getTarget()
          .implements("sigs.k8s.io/controller-runtime/pkg/builder", "Builder", _) and
      pred = call.getReceiver() and
      succ = call.getResult(0)
    )
  }
}

private module UnscopedWatchFlow = TaintTracking::Global<UnscopedWatchConfig>;

/**
 * Flow from ANY `manager.Options` struct literal to `manager.New()` options arg.
 */
private module AnyOptionsToNewConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(StructLit sl |
      sl = node.asExpr() and
      sl.getType()
          .hasQualifiedName("sigs.k8s.io/controller-runtime/pkg/manager", "Options")
    )
  }

  predicate isSink(DataFlow::Node node) {
    exists(Manager::NewManager newMgr | node = newMgr.getArgument(1))
  }
}

private module AnyOptionsToNewFlow = TaintTracking::Global<AnyOptionsToNewConfig>;

/**
 * Flow from manager.New() result through ControllerManagedBy() to watch receivers.
 */
private module ManagerToWatchConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(Manager::NewManager newMgr | node = newMgr.getResult(0))
  }

  predicate isSink(DataFlow::Node node) {
    exists(K8sController::ResourceWatchOperation watch |
      not watch instanceof K8sController::WebhookResourceWatchOperation and
      node = watch.getReceiver()
    )
  }

  predicate isAdditionalFlowStep(DataFlow::Node pred, DataFlow::Node succ) {
    exists(Manager::ControllerManagedBy cmb |
      pred = cmb.getArgument(0) and
      succ = cmb.getResult(0)
    )
    or
    exists(DataFlow::MethodCallNode call |
      call.getTarget()
          .implements("sigs.k8s.io/controller-runtime/pkg/builder", "Builder", _) and
      pred = call.getReceiver() and
      succ = call.getResult(0)
    )
  }
}

private module ManagerToWatchFlow = TaintTracking::Global<ManagerToWatchConfig>;

from
  K8sController::ResourceWatchOperation watch, Type resourceType, FuncDef fdef
where
  not watch instanceof K8sController::WebhookResourceWatchOperation and
  (
    UnscopedWatchFlow::flowTo(watch.getReceiver())
    or
    exists(Manager::NewManager newMgr |
      ManagerToWatchFlow::flow(newMgr.getResult(0), watch.getReceiver()) and
      newMgr.getArgument(1).getType()
          .hasQualifiedName("sigs.k8s.io/controller-runtime/pkg/manager", "Options") and
      not AnyOptionsToNewFlow::flowTo(newMgr.getArgument(1))
    )
  ) and
  resourceType = getTypeAutoDereference(watch.getArgument(0).getType()) and
  fdef = callNodeToFuncDef(watch)
select watch,
  "Watch $@ for type $@ is cluster-wide: associated manager has no DefaultNamespaces (in $@)",
  watch, watch.getCalleeName() + "()", resourceType, resourceType.getQualifiedName(), fdef,
  fdef.getName() + "()"

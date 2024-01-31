/**
 * @name DisableFor contradicts controller builder watch
 * @description [BETA] A type listed in `client.Options.Cache.DisableFor` is also used in a controller
 *              builder `For()`, `Owns()`, or `Watches()` call. `DisableFor` only affects
 *              `client.Get()`/`client.List()` — it does NOT prevent the builder from creating
 *              a cluster-wide informer for that type.
 * @kind problem
 * @problem.severity warning
 * @tags beta
 * @id go/beagle-queries-indicator/kubernetes-controller-disablefor-contradiction
 */

import go
import beagle

/**
 * Types that appear in a `DisableFor` field of a `client.CacheOptions` struct literal.
 */
private Type getDisableForType() {
  exists(StructLit cacheOpts, int i, CompositeLit sl, Expr elem |
    cacheOpts.getType()
        .hasQualifiedName("sigs.k8s.io/controller-runtime/pkg/client", "CacheOptions") and
    cacheOpts.getKey(i).(Ident).getName() = "DisableFor" and
    sl = cacheOpts.getValue(i) and
    elem = sl.getAnElement() and
    result = getTypeAutoDereference(elem.getType())
  )
}

from
  K8sController::ResourceWatchOperation watch, Type watchType, Type disabledType, FuncDef fdef
where
  not watch instanceof K8sController::WebhookResourceWatchOperation and
  watchType = getTypeAutoDereference(watch.getArgument(0).getType()) and
  disabledType = getDisableForType() and
  watchType = disabledType and
  fdef = callNodeToFuncDef(watch)
select watch,
  "Watch $@ for type $@ contradicts DisableFor — the builder still creates a cluster-wide informer for this type (in $@)",
  watch, watch.getCalleeName() + "()", watchType, watchType.getQualifiedName(), fdef,
  fdef.getName() + "()"

/**
 * @name Invisible informer from client.Get/List
 * @description [BETA] A `client.Get()` or `client.List()` call on a type that is not registered in
 *              `ByObject`, `DisableFor`, or any builder watch. On first access, controller-runtime
 *              silently creates a cluster-wide informer for this type — the most dangerous
 *              anti-pattern because it is invisible during code review.
 * @kind problem
 * @problem.severity warning
 * @tags beta
 * @id go/beagle-queries-indicator/kubernetes-controller-invisible-informer
 */

import go
import beagle

/**
 * Types explicitly registered in builder watches (For/Owns/Watches/WatchesMetadata).
 */
private Type getWatchedType() {
  exists(K8sController::ResourceWatchOperation watch |
    result = getTypeAutoDereference(watch.getArgument(0).getType())
  )
}

/**
 * Types listed in a `DisableFor` field of a `client.CacheOptions` struct literal.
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

/**
 * Types registered in ByObject map literals (map[client.Object]cache.ByObject).
 */
private Type getByObjectType() {
  exists(CompositeLit ml, Expr key |
    ml.getType().(MapType).getValueType()
        .hasQualifiedName("sigs.k8s.io/controller-runtime/pkg/cache", "ByObject") and
    key = ml.getKey(_) and
    result = getTypeAutoDereference(key.getType())
  )
}

/**
 * Holds if `listType` is a Kubernetes list type (e.g. `PodList`) whose singular
 * form (`Pod`) is `singularType`.  Controller-runtime uses the same informer for
 * both, so a `List(ctx, &PodList{})` call reuses the informer from `For(&Pod{})`.
 */
private predicate isListTypeOf(Type listType, Type singularType) {
  listType.getName() = singularType.getName() + "List" and
  listType.getPackage() = singularType.getPackage()
}

/**
 * Holds if `t` is covered by an existing informer — either directly watched,
 * in ByObject/DisableFor, or is a list type whose singular form is covered.
 */
private predicate isCoveredByInformer(Type t) {
  t = getWatchedType()
  or
  t = getDisableForType()
  or
  t = getByObjectType()
  or
  isListTypeOf(t, getWatchedType())
  or
  isListTypeOf(t, getDisableForType())
  or
  isListTypeOf(t, getByObjectType())
}

/**
 * Tracks flow from `client.New()` / `client.NewWithWatch()` return values to
 * Get/List receivers.  These functions create non-cached direct API clients that
 * do not create informers, so results reachable from them should be suppressed.
 */
private module DirectClientConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(DataFlow::CallNode call |
      call.getTarget()
          .hasQualifiedName("sigs.k8s.io/controller-runtime/pkg/client",
            ["New", "NewWithWatch"]) and
      node = call.getResult(0)
    )
  }

  predicate isSink(DataFlow::Node node) {
    exists(CachedClientGetOrList call | node = call.getReceiver())
  }
}

private module DirectClientFlow = TaintTracking::Global<DirectClientConfig>;

/**
 * A call to `Get` or `List` on a cache-backed client (`client.Client`), not a bare
 * `client.Reader`.  `mgr.GetAPIReader()` returns `client.Reader` which does NOT
 * implement `client.Client`, so calls through it are excluded — they go directly
 * to the API server without creating informers.
 */
private class CachedClientGetOrList extends DataFlow::MethodCallNode {
  CachedClientGetOrList() {
    exists(Method m |
      this.getTarget() = m and
      m.implements("sigs.k8s.io/controller-runtime/pkg/client", "Reader", ["Get", "List"])
    ) and
    (
      this.getReceiver().getType()
          .implements("sigs.k8s.io/controller-runtime/pkg/client", "Client")
      or
      // Fallback: receiver struct embeds client.Client but a field shadows a promoted
      // method (e.g. `Scheme *runtime.Scheme` shadows `Client.Scheme()`), which breaks
      // the implements() forall-over-methods check.
      exists(StructType st, Type embeddedType |
        st = getTypeAutoDereference(this.getReceiver().getType()).getUnderlyingType() and
        st.hasOwnField(_, _, embeddedType, true) and
        getTypeAutoDereference(embeddedType)
            .hasQualifiedName("sigs.k8s.io/controller-runtime/pkg/client", "Client")
      )
    )
  }

  /**
   * Returns the resource type accessed by this call.
   * - `Get(ctx, key, obj, opts...)`: the object is argument 2.
   * - `List(ctx, list, opts...)`:    the list is argument 1.
   */
  Type getObjectType() {
    this.getCalleeName() = "Get" and
    result = getTypeAutoDereference(this.getArgument(2).getType())
    or
    this.getCalleeName() = "List" and
    result = getTypeAutoDereference(this.getArgument(1).getType())
  }
}

from CachedClientGetOrList call, Type objType, FuncDef fdef
where
  objType = call.getObjectType() and
  not isCoveredByInformer(objType) and
  objType.hasQualifiedName(_, _) and
  not objType.hasQualifiedName("sigs.k8s.io/controller-runtime/pkg/client", _) and
  not DirectClientFlow::flowTo(call.getReceiver()) and
  fdef = callNodeToFuncDef(call)
select call,
  "$@ on type $@ may create an invisible cluster-wide informer — type is not in ByObject, DisableFor, or any builder watch (in $@)",
  call, call.getCalleeName() + "()", objType, objType.getQualifiedName(), fdef,
  fdef.getName() + "()"

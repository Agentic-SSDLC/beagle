/**
 * @name Kubernetes Client Informer definitions - `cache.Config{}`
 * @description Kubernetes client informers are a "manual way" of watching changes for a given resource type.
 *              This version fo the query identifies informers defined through [`cache.Config{}`](https://pkg.go.dev/k8s.io/client-go/tools/cache#NewInformer).
 *              See `K8sControllerClient::K8sClientInformerFunction` for the functions attached.
 * @kind problem
 * @problem.severity info
 * @id go/beagle-queries-indicator/kubernetes-client-informer-cache-config
 */

import go
import beagle

/**
 * Flow to model the config.Cache{} structure literal definition to the call to cache.New(config)
 */
private module CacheConfigToCacheNew implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(StructLit sl |
      sl.getType().hasQualifiedName("k8s.io/client-go/tools/cache", "Config") and node.asExpr() = sl
    )
  }

  predicate isSink(DataFlow::Node node) {
    exists(DataFlow::CallNode call |
      call.getTarget().hasQualifiedName("k8s.io/client-go/tools/cache", "New") and
      node = call.getArgument(0)
    )
  }

  /**
   * Extracts the type (hidden behind a pointer) passed for the `ObjecType` key.
   * This is the type that will effectively be watched by the informer.
   */
  additional Type getObjectType(DataFlow::Node node) {
    isSource(node) and
    exists(int i, StructLit sl |
      sl = node.asExpr() and
      sl.getKey(i).(Ident).getName() = "ObjectType" and
      result = sl.getValue(i).getType().(PointerType).getBaseType()
    )
  }
}

module Flow = TaintTracking::Global<CacheConfigToCacheNew>;

from
  DataFlow::Node config, DataFlow::CallNode callNew, DataFlow::Node callNewArg, Type objectType,
  FuncDef fdef
where
  Flow::flow(config, callNewArg) and
  objectType = CacheConfigToCacheNew::getObjectType(config) and
  callNew.getAnArgument() = callNewArg and
  fdef = callNodeToFuncDef(callNew)
select callNew, "Informer is created with $@ for type $@ in function $@", config,
  "cache.Config structure literal", objectType, objectType.getQualifiedName(), fdef,
  fdef.getName() + "()"

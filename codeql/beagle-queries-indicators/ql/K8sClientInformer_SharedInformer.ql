/**
 * @name Kubernetes Client Informer definitions - `AddEventHandler()` for `SharedInformer`
 * @description Kubernetes client informers are a "manual way" of watching changes for a given resource type.
 *              This version fo the query identifies [`AddEventHandler()` for `SharedInformer` and `SharedIndexInformer`](https://pkg.go.dev/k8s.io/client-go/tools/cache#SharedInformer).
 *              See `K8sControllerClient::K8sClientInformerFunction` for the functions attached.
 * @kind problem
 * @problem.severity info
 * @id go/beagle-queries-indicator/kubernetes-client-informer-sharedinformer
 */

import go
import beagle

from
  DataFlow::MethodCallNode callAddEventHandler, DataFlow::MethodCallNode callInformer,
  Type informerType, FuncDef fdef, string typeShorthand
where
  callAddEventHandler
      .getTarget()
      .implements("k8s.io/client-go/tools/cache", ["SharedInformer", "SharedIndexInformer"],
        ["AddEventHandler", "AddEventHandlerWithResyncPeriod"]) and
  callInformer.getCalleeName() = "Informer" and
  DataFlow::localFlow(callInformer, callAddEventHandler.getReceiver()) and
  informerType = callInformer.getReceiver().getType() and
  fdef = callNodeToFuncDef(callAddEventHandler) and
  typeShorthand = informerType.getQualifiedName().regexpCapture(".*\\/(.*\\.[A-Z].*)Informer$", 1)
select callAddEventHandler,
  "Informer is created with type $@ (observes changes for $@) with $@ in function $@", informerType,
  informerType.getQualifiedName(), typeShorthand, typeShorthand, callAddEventHandler,
  callAddEventHandler.getCalleeName(), fdef, fdef.getName() + "()"

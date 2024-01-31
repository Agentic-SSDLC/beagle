/**
 * @name Kubernetes Client Informer definitions - `NewInformer()`
 * @description Kubernetes client informers are a "manual way" of watching changes for a given resource type.
 *              This version fo the query identifies [`NewInformer()`](https://pkg.go.dev/k8s.io/client-go/tools/cache#NewInformer) calls.
 *              See `K8sControllerClient::K8sClientInformerFunction` for the functions attached.
 * @kind problem
 * @problem.severity info
 * @id go/beagle-queries-indicator/kubernetes-client-informer-newinformer
 */

import go
import beagle

from DataFlow::CallNode callNewInformer, Type informerType, FuncDef fdef
where
  callNewInformer.getTarget().hasQualifiedName("k8s.io/client-go/tools/cache", "NewInformer") and
  informerType = callNewInformer.getArgument(1).getType().(PointerType).getBaseType() and
  fdef = callNodeToFuncDef(callNewInformer)
select callNewInformer, "Informer is created for type $@ with $@ in function $@", informerType,
  informerType.getQualifiedName(), callNewInformer, callNewInformer.getCalleeName(), fdef,
  fdef.getName() + "()"

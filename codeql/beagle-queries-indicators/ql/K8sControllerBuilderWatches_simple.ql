/**
 * @name Kubernetes Controller Builder watch operations for resource type (Simple version)
 * @description [Kubernetes Controller Builder watch operations](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/builder#Builder)
 *              This will not attempt to resolve watched types and is best used to identify false negatives.
 * @kind problem
 * @problem.severity info
 * @id go/beagle-queries-indicator/kubernetes-controller-builder-watches-simple-version
 */

import go
import beagle

from K8sController::ResourceWatchOperation obsCall, FuncDef fdef
where fdef = callNodeToFuncDef(obsCall)
select obsCall, "Kubernetes Controller Builder calls $@ to watch resource declared in $@", obsCall,
  obsCall.getCalleeName() + "()", fdef, fdef.getName() + "()"

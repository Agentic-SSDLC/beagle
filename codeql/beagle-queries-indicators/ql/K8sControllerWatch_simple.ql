/**
 * @name Kubernetes Controller watch operations for resource type (Simple version)
 * @description [Kubernetes `Controller.Watch()`](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/Controller#Watch)
 *              This will not attempt to resolve watched types and is best used to identify false negatives.
 * @kind problem
 * @problem.severity info
 * @id go/beagle-queries-indicator/kubernetes-controller-watch-simple-version
 */

import go
import beagle

from K8sController::Controller::Watch call, FuncDef fdef
where fdef = callNodeToFuncDef(call)
select call, "Kubernetes Controller calls $@ to watch resources declared in $@", call,
  call.getTarget().getQualifiedName(), fdef, fdef.getName() + "()"

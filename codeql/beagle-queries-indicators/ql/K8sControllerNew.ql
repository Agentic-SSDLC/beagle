/**
 * @name Creates a new Kubernetes Controller (without using Builder)
 * @description [Kubernetes `Controller.New()`](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/Controller#New)
 * @kind problem
 * @problem.severity info
 * @id go/beagle-queries-indicator/kubernetes-controller-new
 */

import go
import beagle

from K8sController::Controller::New call, FuncDef fdef
where fdef = callNodeToFuncDef(call)
select call,
  "Kubernetes Controller calls $@ to create a new controller (without Builder) declared in $@",
  call, call.getCalleeName() + "()", fdef, fdef.getName() + "()"

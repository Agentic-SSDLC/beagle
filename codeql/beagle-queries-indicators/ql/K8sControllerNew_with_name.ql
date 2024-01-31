/**
 * @name Creates a new Kubernetes Controller (without using Builder)
 * @description [Kubernetes `Controller.New()`](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/Controller#New)
 * @kind problem
 * @problem.severity info
 * @id go/beagle-queries-indicator/kubernetes-controller-new-with-name
 */

import go
import beagle

from K8sController::Controller::New call, FuncDef fdef, DataFlow::ArgumentNode arg
where fdef = callNodeToFuncDef(call) and arg = call.getArgument(0)
select call, "Call to $@ to create a new controller named '$@' declared in $@", call,
  call.getCalleeName() + "()", arg, getStringOrExpressionValue(arg), fdef, fdef.getName() + "()"

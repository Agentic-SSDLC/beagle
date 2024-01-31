/**
 * @name Kubernetes Controller Builder Named()
 * @description [Kubernetes Controller `Builder.Named()`](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/builder#Builder.Named)
 * @kind problem
 * @problem.severity info
 * @id go/beagle-queries-indicator/kubernetes-controller-builder-named
 */

import go
import beagle

from Builder::Named namedCall, DataFlow::ArgumentNode arg, FuncDef fdef
where
  arg = namedCall.getAnArgument() and
  fdef = callNodeToFuncDef(namedCall)
select namedCall, "Kubernetes Controller Builder calls $@ to name the controller $@ declared in $@",
  namedCall, namedCall.getCalleeName() + "()", arg, getStringOrExpressionValue(arg),
  fdef, fdef.getName() + "()"

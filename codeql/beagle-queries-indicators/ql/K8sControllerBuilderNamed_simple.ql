/**
 * @name Kubernetes Controller Builder Named() (Simple version)
 * @description [Kubernetes Controller `Builder.Named()`](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/builder#Builder.Named)
 *              This will not attempt to resolve the name for the controller and
 *              is best used to identify false negatives.
 * @kind problem
 * @problem.severity info
 * @id go/beagle-queries-indicator/kubernetes-controller-builder-named-simple
 */

import go
import beagle

from Builder::Named namedCall, FuncDef fdef
where fdef = callNodeToFuncDef(namedCall)
select namedCall, "Kubernetes Controller Builder calls $@ to name the controller declared in $@",
  namedCall, namedCall.getCalleeName() + "()", fdef, fdef.getName() + "()"

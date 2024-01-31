/**
 * @name Calls to `mgr.Add()`
 * @description a `Runnable` type can be added to the manager, these are additional bits of logic that will be started alongside the main controller.
 * @kind problem
 * @problem.severity info
 * @id go/beagle-queries-indicator/kubernetes-controller-manager-add
 */

import go
import beagle

from DataFlow::MethodCallNode call, PointerType runnableType, FuncDef fdef
where
  call.getTarget().hasQualifiedName("sigs.k8s.io/controller-runtime/pkg/manager", "Manager", "Add") and
  runnableType = call.getArgument(0).getType() and
  fdef = callNodeToFuncDef(call)
select call, "call to $@ with Runnable type $@ in function $@", call, call.getCalleeName() + "()",
  runnableType.getBaseType(), runnableType.getBaseType().getQualifiedName(), fdef, fdef.getName() + "()"
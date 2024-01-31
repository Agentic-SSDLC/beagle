/**
 * @name Kubernetes Client read/update/write operations on resources (Simple version)
 * @description
 * @kind problem
 * @problem.severity info
 * @id go/beagle-queries-indicator/kubernetes-client-ops-resource-simple
 */

import go
import beagle

from Abstract::GenericRange k8sClientOps, DataFlow::CallNode call, FuncDef fdef
where
  call = k8sClientOps.getACall() and
  fdef = callNodeToFuncDef(call)
select call, "Kubernetes Controller Client calls $@ in function $@", call,
  call.getCalleeName() + "()", fdef, fdef.getName() + "()"

/**
 * @name OpenShift library-go `resourceapply.Apply*()`, `resourceapply.Delete*()`, and `resourceapply.Sync*()` operations for resources
 * @description [`resourceapply.Apply*()`, `resourceapply.Delete*()`](https://pkg.go.dev/github.com/openshift/library-go/pkg/operator/resource/resourceapply) are a set of functions that will apply (create/modify) or delete the resource passed on their 3rd parameter.
 *              [`resourceapply.Sync*()`](https://pkg.go.dev/github.com/openshift/library-go/pkg/operator/resource/resourceapply) are function wrappers to synchronize (i.e. copy with optional filtering) Secret and ConfigMap resources accross namespaces.
 *              These functions are wrappers to create or modify a resource on the Kubernetes API. The newly updated resource is returned as first parameter.
 *              These functions can be used at the operator's installation/startup (to ensure the execution environment is as expected) or during the operator execution.
 *              *One caveat of this query is that it will not find `Apply*()` calls if they (or their ancestors) are passed as a callback to another function*. That is to say, only direct calls will be returned.
 * @kind problem
 * @problem.severity info
 * @id go/beagle-queries-indicator/openshift-library-go-apply-functions
 */

import go
import beagle
import semmle.go.dataflow.ExternalFlow

from
  DataFlow::ArgumentNode node, DataFlow::CallNode call, Type resourceType, FuncDef fdef,
  string opName
where
  sinkNode(node,
    [
      "openshift-library-go-apply-funcs", "openshift-library-go-delete-funcs",
      "openshift-library-go-sync-funcs"
    ]) and
  node.argumentOf(call.asExpr(), node.getPosition()) and
  resourceType = call.getResult(0).getType().(PointerType).getBaseType() and
  fdef = callNodeToFuncDef(call) and
  (
    call.getCalleeName().matches("Apply%") and opName = "create/modify"
    or
    call.getCalleeName().matches("Delete%") and opName = "delete"
    or
    call.getCalleeName().matches("Sync%") and opName = "copy accross namespaces"
  )
select call, "call to $@ to $@ resource $@ in function $@", call, call.getCalleeName() + "()",
  opName, opName, resourceType, resourceType.getQualifiedName(), fdef, fdef.getName() + "()"

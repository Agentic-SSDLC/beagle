/**
 * @name Kubernetes Client read/update/write operations on resources
 * @description All interactions of the Kubernetes Client with the Kubernetes API, with types.
 * @kind problem
 * @problem.severity info
 * @id go/beagle-queries-indicator/kubernetes-client-ops-resource
 */

import go
import beagle

private predicate in_excluded_files(DataFlow::Node n) {
  n.asExpr().getLocation().getFile().getBaseName().matches(["%_wrapper.go", "zz_%.go"])
}

from
  Abstract::GenericRange range, DataFlow::Node node, DataFlow::CallNode call, Type resourceType,
  FuncDef fdef
where
  call = range.getACall() and
  node = range.getOutput().getNode(call) and
  (
    if node.getType() instanceof PointerType
    then resourceType = node.getType().(PointerType).getBaseType()
    else resourceType = node.getType()
  ) and
  fdef = callNodeToFuncDef(call) and
  not (in_excluded_files(node) or in_excluded_files(call)) // Remove noise from type wrappers and generated deepcopy code.
select call, "Kubernetes Client calls $@ to obtain resource $@ in function $@", call,
  call.getCalleeName() + "()", resourceType, resourceType.getName(), fdef, fdef.getName() + "()"

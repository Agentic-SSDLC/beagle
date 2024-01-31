/**
 * @name Kubernetes Controller Builder watch operations for resource type
 * @description [Kubernetes Controller Builder watch operations](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/builder#Builder)
 * @kind problem
 * @problem.severity info
 * @id go/beagle-queries-indicator/kubernetes-controller-builder-watches
 */

import go
import beagle

/**
 * Flow to identify which resouces types ends up being watched.
 *
 * We need this flow since several controllers use resources types from function results.
 */
module ResourceTypesFlow implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) { node.asExpr() instanceof StructLit }

  predicate isSink(DataFlow::Node node) {
    exists(K8sController::ResourceWatchOperation callNode | node = callNode.getArgument(0))
  }

  predicate isAdditionalFlowStep(DataFlow::Node fromNode, DataFlow::Node toNode) {
    exists(Write w |
      w.writesField(toNode.(DataFlow::PostUpdateNode).getPreUpdateNode(), _, fromNode)
    )
  }
}

module Flow = TaintTracking::Global<ResourceTypesFlow>;

from
  DataFlow::Node source, DataFlow::Node sink, K8sController::ResourceWatchOperation obsCall, Type resourceType,
  FuncDef fdef
where
  Flow::flow(source, sink) and
  obsCall.getArgument(0) = sink and
  resourceType = source.asExpr().(StructLit).getType() and
  fdef = callNodeToFuncDef(obsCall)
select obsCall, "Kubernetes Controller Builder calls $@ to watch resource $@ declared in $@",
  obsCall, obsCall.getCalleeName() + "()", resourceType, resourceType.getQualifiedName(), fdef,
  fdef.getName() + "()"

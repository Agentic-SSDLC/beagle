/**
 * @name K8s object retrieved from the API to pod definition
 * @description Finds pod definitions that are filled with objects retrieved from the k8s API, these retrieved objects are potentially controlled by users.
 * @kind path-problem
 * @severity warning
 * @security-severity 5
 * @id go/beagle-path-queries/k8s-object-to-pod-definition
 */

import go
import beagle

predicate writeToPodContainerDefinition(Write w, DataFlow::Node rhs, string s) {
  (
    exists(ValueEntity v |
      w.writes(v, rhs) and
      s = v.getQualifiedName()
    )
    or
    exists(DataFlow::Node base, Field field |
      w.writesField(base, field, rhs) and
      s = field.getQualifiedName()
    )
  ) and
  s.matches(["k8s.io/api/core/v1.PodSpec.%", "k8s.io/api/core/v1.%Container.%"])
}

private module FlowAtoBImpl implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) { node.asExpr() instanceof StructLit }

  predicate isSink(DataFlow::Node node) {
    node instanceof ArgumentNode and
    exists(DataFlow::Node n |
      FlowBtoCImpl::isSource(n) and
      node = n.(DataFlow::PostUpdateNode).getPreUpdateNode()
    )
  }
}

/**
 * Models a flow from a retrieved K8s object (e.g. calls to `Get()`) to a Pod definition.
 */
private module FlowBtoCImpl implements DataFlow::ConfigSig {
  /**
   * Instance of `K8sClient::K8sClientAsSource`
   */
  predicate isSource(DataFlow::Node node) { node instanceof K8sClientAsSource }

  predicate isSink(DataFlow::Node node) { writeToPodContainerDefinition(_, node, _) }
}

private module FlowAtoCImpl implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) { FlowAtoBImpl::isSource(node) }

  predicate isSink(DataFlow::Node node) { FlowBtoCImpl::isSink(node) }
}

module FlowAtoB = TaintTracking::Global<FlowAtoBImpl>;

module FlowBtoC = TaintTracking::Global<FlowBtoCImpl>;

module FlowAtoC = TaintTracking::Global<FlowAtoCImpl>;

import FlowBtoC::PathGraph

from
  DataFlow::Node nodeA, DataFlow::Node nodeBpreUpdate, FlowBtoC::PathNode nodeBpostUpdate,
  FlowBtoC::PathNode sink, Write sinkWrite, Type t, string writesToQn
where
  FlowAtoB::flow(nodeA, nodeBpreUpdate) and
  t = nodeA.getType() and
  nodeBpreUpdate = nodeBpostUpdate.getNode().(DataFlow::PostUpdateNode).getPreUpdateNode() and // Ties FlowAtoB and FlowBtoC together by making sure we're talking about the same node
  FlowBtoC::flowPath(nodeBpostUpdate, sink) and
  FlowAtoC::flow(nodeA, sink.getNode()) and
  writeToPodContainerDefinition(sinkWrite, sink.getNode(), writesToQn)
select sinkWrite, nodeBpostUpdate, sink,
  "Kubernetes object of type $@ (defined here: $@) from the API flows to $@", t, t.pp(), nodeA,
  nodeA.toString(), sinkWrite, "a field in a Pod definition: " + writesToQn

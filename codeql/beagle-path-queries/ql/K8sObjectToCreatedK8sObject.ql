/**
 * @name K8s object retrieved from the API to a new created (or updated) K8s object
 * @description Tracks a K8s object retrieved from the API that is then passed
 *              to a `Create()`, `Update()`, or `Patch()` function. This can be
 *              useful in identifying the get-update logic.
 * @kind path-problem
 * @severity info
 * @id go/beagle-path-queries/k8s-object-to-k8s-object-creation
 */

import go
import beagle

module FlowAtoBImpl implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) { node.asExpr() instanceof StructLit }

  predicate isSink(DataFlow::Node node) {
    node instanceof ArgumentNode and
    exists(DataFlow::Node n |
      FlowBtoCImpl::isSource(n) and
      node = n.(DataFlow::PostUpdateNode).getPreUpdateNode()
    )
  }
}

module FlowBtoCImpl implements DataFlow::ConfigSig {
  /**
   * Instance of `K8sClient::K8sClientAsSource`
   */
  predicate isSource(DataFlow::Node node) { node instanceof K8sClientAsSource }

  /**
   * Instance of `K8sControllerClient::K8sControllerClientAsSink` and one of `Create()`, `Update()`, or `Patch()`.
   */
  predicate isSink(DataFlow::Node node) { node instanceof K8sClientWriteAsSink }

  predicate neverSkip(DataFlow::Node n) { any() }
}

module FlowAtoCImpl implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) { FlowAtoBImpl::isSource(node) }

  predicate isSink(DataFlow::Node node) { FlowBtoCImpl::isSink(node) }

  predicate neverSkip(DataFlow::Node n) { any() }
}

module FlowAtoB = TaintTracking::Global<FlowAtoBImpl>;

module FlowBtoC = TaintTracking::Global<FlowBtoCImpl>;

module FlowAtoC = TaintTracking::Global<FlowAtoCImpl>;

import FlowBtoC::PathGraph

from
  DataFlow::Node nodeA, DataFlow::Node nodeBpreUpdate, FlowBtoC::PathNode nodeBpostUpdate,
  FlowBtoC::PathNode sink, DataFlow::CallNode sinkCall, Type t
where
  FlowAtoB::flow(nodeA, nodeBpreUpdate) and
  t = nodeA.getType() and
  nodeBpreUpdate = nodeBpostUpdate.getNode().(DataFlow::PostUpdateNode).getPreUpdateNode() and // Ties FlowAtoB and FlowBtoC together by making sure we're talking about the same node
  FlowBtoC::flowPath(nodeBpostUpdate, sink) and
  FlowAtoC::flow(nodeA, sink.getNode()) and
  sinkCall.getAnArgument() = sink.getNode().(ArgumentNode)
select sinkCall, nodeBpostUpdate, sink,
  "Kubernetes object of type $@ (defined here: $@) from the API flows to $@", t, t.pp(),
  nodeBpostUpdate.getNode(), nodeBpostUpdate.getNode().toString(), sinkCall,
  sinkCall.getTarget().getName() + "()"

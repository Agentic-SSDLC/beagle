/**
 * @name K8s object retrieved from the API to a NewForConfig*() function call
 * @description Kubernetes Client `NewForConfig*()` allow passing a struct to
 *              describe how the client should connect to the cluster. This
 *              structure contains a field that allows for configuring a
 *              command to dynamically retrieve credentials for the cluster to
 *              connect to.
 * @kind path-problem
 * @severity warning
 * @security-severity 8
 * @id go/beagle-path-queries/k8s-object-to-k8sclient-newforconfig
 */

import go
import beagle

private module FlowAtoBImpl implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) { node.asExpr() instanceof StructLit }

  predicate isSink(DataFlow::Node node) {
    node instanceof DataFlow::ArgumentNode and
    exists(DataFlow::Node n |
      FlowBtoCImpl::isSource(n) and
      node = n.(DataFlow::PostUpdateNode).getPreUpdateNode()
    )
  }
}

private module FlowBtoCImpl implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) { node instanceof K8sClientAsSource }

  predicate isSink(DataFlow::Node node) {
    exists(DataFlow::CallNode call |
      call.getTarget() instanceof KubernetesClientNewFromConfig and
      call.getArgument(0) = node)
  }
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
  FlowBtoC::PathNode sink, DataFlow::CallNode sinkCall, Type t
where
  FlowAtoB::flow(nodeA, nodeBpreUpdate) and
  t = nodeA.getType() and
  nodeBpreUpdate = nodeBpostUpdate.getNode().(DataFlow::PostUpdateNode).getPreUpdateNode() and
  FlowBtoC::flowPath(nodeBpostUpdate, sink) and
  FlowAtoC::flow(nodeA, sink.getNode()) and
  sinkCall.getAnArgument() = sink.getNode().(DataFlow::ArgumentNode)
select sinkCall, nodeBpostUpdate, sink,
  "Kubernetes object of type $@ (defined here: $@) from the API flows to a command execution sink $@",
  t, t.pp(), nodeA, nodeA.toString(), sinkCall, sinkCall.getTarget().getQualifiedName() + "()"

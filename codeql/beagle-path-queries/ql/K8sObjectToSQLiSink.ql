/**
 * @name K8s object retrieved from the API to a SQL injection sink
 * @description Sinks from `semmle.go.security.SqlInjectionCustomizations::SqlInjection::Sink`
 * @kind path-problem
 * @severity warning
 * @security-severity 8
 * @id go/beagle-path-queries/k8s-object-to-sqli-sink
 */

import go
import beagle
import semmle.go.security.SqlInjectionCustomizations

module FlowAtoBImpl implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) { node.asExpr() instanceof StructLit }

  predicate isSink(DataFlow::Node node) {
    node instanceof DataFlow::ArgumentNode and
    exists(DataFlow::Node n |
      FlowBtoCImpl::isSource(n) and node = n.(DataFlow::PostUpdateNode).getPreUpdateNode()
    )
  }
}

module FlowBtoCImpl implements DataFlow::ConfigSig {
  /**
   * Instance of `K8sClient::K8sClientAsSource`
   */
  predicate isSource(DataFlow::Node node) { node instanceof K8sClientAsSource }

  /**
   * Instance of `SqlInjection::Sink` from the std library.
   */
  predicate isSink(DataFlow::Node node) { node instanceof SqlInjection::Sink }
}

module FlowAtoCImpl implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) { FlowAtoBImpl::isSource(node) }

  predicate isSink(DataFlow::Node node) { FlowBtoCImpl::isSink(node) }
}

module FlowAtoC = TaintTracking::Global<FlowAtoCImpl>;

module FlowAtoB = TaintTracking::Global<FlowAtoBImpl>;

module FlowBtoC = TaintTracking::Global<FlowBtoCImpl>;

import FlowBtoC::PathGraph

from
  DataFlow::Node nodeA, DataFlow::Node nodeBpreUpdate, FlowBtoC::PathNode nodeBpostUpdate,
  FlowBtoC::PathNode sink, Type t
where
  FlowAtoB::flow(nodeA, nodeBpreUpdate) and
  t = nodeA.getType() and
  nodeBpreUpdate = nodeBpostUpdate.getNode().(DataFlow::PostUpdateNode).getPreUpdateNode() and
  FlowBtoC::flowPath(nodeBpostUpdate, sink) and
  FlowAtoC::flow(nodeA, sink.getNode())
select sink.getNode(), nodeBpostUpdate, sink,
  "Kubernetes object of type $@ (declared here: $@) from the API flows to a SQL injection sink with tainted value $@",
  t, t.pp(), nodeA, nodeA.toString(), sink.getNode(), sink.getNode().toString()

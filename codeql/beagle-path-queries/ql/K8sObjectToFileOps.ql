/**
 * @name K8s object retrieved from the API to a filename, file content, or template (from stdlib)
 * @description Finds paths between a K8s object retrieved from the API and
 *              file (filename and writes to file) or templates execution (from
 *              stdlib).
 * @kind path-problem
 * @severity info
 * @id go/beagle-path-queries/k8s-object-to-file-ops
 */

import go
import beagle
import semmle.go.security.TaintedPathCustomizations

module FlowAtoBImpl implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) { node.asExpr() instanceof StructLit }

  predicate isSink(DataFlow::Node node) {
    node instanceof DataFlow::ArgumentNode and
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
   * Instance of `semmle.go.security.TaintedPathCustomizations::TaintedPath::Sink` or arguments to
   * template execution (see `TemplateInstantiation` in stdlib) or arguments to `os.File.Write()`.
   */
  predicate isSink(DataFlow::Node node) {
    node instanceof TaintedPath::Sink
    or
    exists(TemplateInstantiation ti |
      ti.getADataArgument() = node or ti.getTemplateArgument() = node
    )
    or
    exists(DataFlow::CallNode call |
      call.getTarget().hasQualifiedName("os.File", "Write") and
      call.getAnArgument() = node
    )
  }
}

module FlowAtoCImpl implements DataFlow::ConfigSig {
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
  "Kubernetes object of type $@ (declared here: $@) from the API flows to $@ with tainted value $@",
  t, t.pp(), nodeA, nodeA.toString(), sinkCall, sinkCall.getTarget().getName() + "()",
  sink.getNode().(DataFlow::ArgumentNode), sink.getNode().(DataFlow::ArgumentNode).toString()

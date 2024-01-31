/**
 * @name K8s object retrieved from the API to a command execution/injection sink
 * @description See `CustomFlows::CommandExecutionSink` for a list of supported sinks (command execution functions, AWS client from file configuration, Kubernetes client from configuration).
 * @kind path-problem
 * @severity warning
 * @security-severity 8
 * @id go/beagle-path-queries/k8s-object-to-cmd-sink
 */

import go
import beagle

/*
 * This is a bit of a complex query but let's take it step by step.
 * We model a flow from a k8s object obtained from the API to a command execution sink. We need to return the type of the k8s object obtained from the API.
 * Unfortunately there is no way of doing this simply, directly, and reliably (see https://github.com/github/codeql/discussions/15886).
 *
 * So we have to decompose things quite a fair bit:
 * - Flow A to B: We start at the StructLit allocating the object (A), this object is passed to the k8s API client function that fills it from the API (B)
 * - Flow B to C: From the filled object (B), we have a flow to some command execution sink (C)
 * - Flow A to C: This flow makes sure we don't have false results. If it were missing, all StructLit would be marked as going to the sink (obvious False Positive).
 *
 * Note that A->C *and* B->C have to have a `predicate isAdditionalFlowStep()` to handle the way AWS configurations works.
 */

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
 * Models a flow from a retrieved K8s object (e.g. calls to `Get()`) to a Command execution/injection sink.
 * We have an additional flow step to account for files being written and passed around by name: AWS configuration can work by files.
 */
private module FlowBtoCImpl implements DataFlow::ConfigSig {
  /**
   * Instance of `K8sClient::K8sClientAsSource`
   */
  predicate isSource(DataFlow::Node node) { node instanceof K8sClientAsSource }

  /**
   * Instance of `CommandExecutionSink`
   */
  predicate isSink(DataFlow::Node node) { node instanceof CommandExecutionSink }

  /**
   * Required for AWS configuration.
   *
   * This deals with tainted data transiting through a file (file contents to filename in the case that interests us)
   * and tainted data going through the `SharedConfigFiles` field on a `session.Options` structure.
   */
  predicate isAdditionalFlowStep(DataFlow::Node fromNode, DataFlow::Node toNode) {
    FileWriteReadFlow::flow(fromNode, toNode)
    or
    exists(Write w, Field f |
      f.hasQualifiedName([
          "github.com/aws/aws-sdk-go/aws/session", "github.com/aws/aws-sdk-go-v2/aws/session"
        ], "Options", "SharedConfigFiles") and
      w.writesField(toNode.(DataFlow::PostUpdateNode).getPreUpdateNode(), f, fromNode)
    )
  }
}

private module FlowAtoCImpl implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) { FlowAtoBImpl::isSource(node) }

  predicate isSink(DataFlow::Node node) { FlowBtoCImpl::isSink(node) }

  predicate isAdditionalFlowStep(DataFlow::Node fromNode, DataFlow::Node toNode) {
    FlowBtoCImpl::isAdditionalFlowStep(fromNode, toNode)
  }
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
  sinkCall.getAnArgument() = sink.getNode().(DataFlow::ArgumentNode)
select sinkCall, nodeBpostUpdate, sink,
  "Kubernetes object of type $@ (defined here: $@) from the API flows to a command execution/injection vector sink $@",
  t, t.pp(), nodeA, nodeA.toString(), sinkCall, sinkCall.getTarget().getQualifiedName() + "()"

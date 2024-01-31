/**
 * @name K8s object -> template evaluation data -> template evaluated -> K8s object
 * @description This query follows complicated flow whereby (1) a K8s object is retrieved from the API, (2) data from this object is used as the data for a template evaluation, (3) the evaluated template finds its way as a K8s object (e.g. an object gets created).
 *              This is problematic since the [(text) templating logic](https://pkg.go.dev/text/template#Template.Execute) does not escape newlines or `---` sequences, leading to a partial control (with truncation) of the YAML definition for the object or content. See `go/beagle-queries-indicator/template-instantiation` for sinks and description.
 * @kind path-problem
 * @severity warning
 * @security-severity 7
 * @id go/beagle-path-queries/k8s-object-to-operators-template-sink-full
 */

import go
import beagle

newtype MyFlowState =
  NotEvaledTemplate() or
  EvaledTemplate()

private module FlowAtoBImpl implements DataFlow::StateConfigSig {
  class FlowState = MyFlowState;

  predicate isSource(DataFlow::Node node, FlowState state) {
    node instanceof K8sClientAsSource and state instanceof NotEvaledTemplate
  }

  predicate isSink(DataFlow::Node node, FlowState state) {
    state instanceof EvaledTemplate and node instanceof K8sClientWriteAsSink
  }

  predicate isAdditionalFlowStep(Node node1, FlowState state1, Node node2, FlowState state2) {
    state1 instanceof NotEvaledTemplate and
    exists(TemplateInstantiation::Range templateExec, DataFlow::CallNode call |
      templateExec.getADataArgument() = node1 and
      call = node1.(DataFlow::ArgumentNode).getCall() and
      node2 = templateEvalResultNode(call) and
      state2 = EvaledTemplate()
    )
  }
}

DataFlow::Node templateEvalResultNode(DataFlow::CallNode call) {
  if call.getTarget().getNumResult() = 2
  then result = call.getResult(0) // OpenShift RedHat Community of Practice
  else result = call.getArgument(0) // text/template.Template.Execute*()
}

private module FlowBtoCImpl implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(DataFlow::Node n, DataFlow::CallNode call |
      FlowAtoBImpl::isSink(n) and
      call = n.(DataFlow::ArgumentNode).getCall() and
      node = templateEvalResultNode(call)
    )
  }

  predicate isSink(DataFlow::Node node) { node instanceof K8sClientWriteAsSink }
}

module FlowAtoB = TaintTracking::GlobalWithState<FlowAtoBImpl>;

import FlowAtoB::PathGraph

from
  FlowAtoB::PathNode source, FlowAtoB::PathNode sink, Type t, DataFlow::CallNode k8sWriteCall,
  DataFlow::CallNode templateExecCall, TemplateInstantiation::Range templateRange
where
  t = getTypeAutoDereference(source.getNode().getType()) and
  FlowAtoB::flowPath(source, sink) and
  k8sWriteCall = sink.getNode().(DataFlow::ArgumentNode).getCall() and
  templateRange.getADataArgument() = source.getASuccessor+().getNode() and
  templateExecCall = templateRange.getADataArgument().(DataFlow::ArgumentNode).getCall()
select templateExecCall, source, sink,
  "Kubernetes object of type $@ ($@) flows from the K8s API, to the data argument for a $@, and the evaluated template gets $@ on the K8s API",
  t, t.pp(), source, "defined here", templateExecCall, "template evaluation", sink.getNode(),
  k8sWriteCall.getTarget().getName().toLowerCase() + "d"

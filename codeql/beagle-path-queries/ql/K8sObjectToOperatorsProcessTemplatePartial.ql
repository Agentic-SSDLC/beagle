/**
 * @name K8s object -> template evaluation data
 * @description This query follows a flow whereby a K8s object is retrieved from the API, data from this object is used as the data argument for a template evaluation call.
 *              This is problematic since the [(text) templating logic](https://pkg.go.dev/text/template#Template.Execute) does not escape newlines or `---` sequences, leading to a partial control (with truncation) of the YAML definition for the object or content. See `go/beagle-queries-indicator/template-instantiation` for sinks and description.
 *              Another query (go/beagle-path-queries/k8s-object-to-operators-template-sink-full) exists to model K8s object -> template call -> K8s object.
 * @kind path-problem
 * @severity warning
 * @security-severity 5
 * @id go/beagle-path-queries/k8s-object-to-operators-template-sink-partial
 */

import go
import beagle

private module FlowAtoBImpl implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    node instanceof K8sClientAsSource
  }

  predicate isSink(DataFlow::Node node) {
    exists(TemplateInstantiation::Range templateExec|
      templateExec.getADataArgument() = node
    )
  }
}

DataFlow::Node templateCallFromDataArgument(DataFlow::Node templateDataArgument) {
  exists(TemplateInstantiation::Range templateExec |
    templateExec.getADataArgument() = templateDataArgument and
    result = templateDataArgument.(DataFlow::ArgumentNode).getCall()
  )
}

module FlowAtoB = TaintTracking::Global<FlowAtoBImpl>;

import FlowAtoB::PathGraph

from
  FlowAtoB::PathNode source, FlowAtoB::PathNode sink, Type t,
  DataFlow::CallNode templateExecCall //, TemplateInstantiation::Range templateRange
where
  t = getTypeAutoDereference(source.getNode().getType()) and
  FlowAtoB::flowPath(source, sink) and
  templateExecCall = templateCallFromDataArgument(sink.getNode())
select templateExecCall, source, sink,
  "Kubernetes object of type $@ ($@) flows from the K8s API to $@ for a call to $@",
  t, t.pp(), source, "defined here", sink.getNode(), "the data argument", templateExecCall, "a template evaluation"
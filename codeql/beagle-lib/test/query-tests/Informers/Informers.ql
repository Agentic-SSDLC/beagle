/**
 * @kind path-problem
 * @severity info
 * @id go/beagle-lib/test-informers-file
 */

import go
import K8sClient::K8sClient
import CustomFlows

private module Testing implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) { node instanceof K8sClientAsSource }

  predicate isSink(DataFlow::Node node) {
    // For the sake of testing, let's say the first arg to fmt.Printf() is the sink
    exists(DataFlow::CallNode call | call.getCalleeName() = "Printf" and node = call.getArgument(1))
  }
}

module Flow = TaintTracking::Global<Testing>;

import Flow::PathGraph

from Flow::PathNode source, Flow::PathNode sink, K8sClientInformerFunction kcif, string functionName
where
  Flow::flowPath(source, sink) and
  kcif.getAnInput() = source.getNode().asParameter() and
  if kcif.getName() != ""
  then functionName = kcif.getName()
  else functionName = "Anonymous Function"
select kcif, source, sink, "$@: $@ -> $@", kcif, functionName, source.getNode(),
  source.getNode().toString(), sink.getNode(), sink.getNode().toString()

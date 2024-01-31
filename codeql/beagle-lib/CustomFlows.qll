import go
import DataFlow
import K8sControllerClient::K8sControllerClient
import semmle.go.dataflow.ExternalFlow
import semmle.go.security.CommandInjection
import AwsClient

/**
 * TaintTracking configuration to model file operations.
 * AWS client can load its configuration from a file, we need to track this.
 */
module FileWriteReadFlowConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(DataFlow::MethodCallNode call |
      call.getTarget().getQualifiedName().matches("os.File.Write%") and
      node = call.getAnArgument()
    )
  }

  predicate isSink(DataFlow::Node node) {
    exists(DataFlow::MethodCallNode call |
      call.getTarget().getQualifiedName().matches("os.File.Read%") and
      node = call.getArgument(0)
    )
    or
    exists(DataFlow::MethodCallNode call |
      call.getTarget().hasQualifiedName("os.File", "Name") and
      node = call.getResult()
    )
  }

  predicate isAdditionalFlowStep(DataFlow::Node source, DataFlow::Node sink) {
    // We also taint the file name because it can be passed by name to something else
    exists(DataFlow::MethodCallNode call |
      call.getTarget().hasQualifiedName("os.File", "Name") and
      source = call.getReceiver() and
      sink = call.getResult()
    )
    or
    exists(DataFlow::MethodCallNode call |
      call.getTarget().getQualifiedName().matches("os.File.Read%") and
      source = call.getReceiver() and
      sink = call.getAnArgument()
    )
  }
}

module FileWriteReadFlow = TaintTracking::Global<FileWriteReadFlowConfig>;

/**
 * Command Execution and injections sinks (anything that leads to a RCE):
 * - `CommandInjection::CommandNameAsSink` and arguments to `SystemCommandExecution` (from stdlib)
 * - AWS client configuration
 * - Kuberentes "client cli" (not the controller client) configuration
 */
class CommandExecutionSink extends DataFlow::Node {
  CommandExecutionSink() {
    this instanceof CommandInjection::CommandNameAsSink // Command name injection
    or
    this instanceof CommandInjection::Sink // Argument injections
    or
    exists(DataFlow::CallNode call |
      call = any(SystemCommandExecution sce) and call.getAnArgument() = this
    )
    or
    exists(DataFlow::CallNode call |
      call.getTarget() = any(InterestingAwsFunction iaf) and call.getAnArgument() = this
    )
    or
    exists(DataFlow::CallNode call |
      this = call.getAnArgument() and sinkNode(this, "kubernetes-clientcmd")
    )
  }
}



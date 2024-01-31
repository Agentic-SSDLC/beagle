private import go
private import semmle.go.security.CommandInjection
private import semmle.go.security.TaintedPathCustomizations

/**
 * This module contains various fixtures for projects under test.
 * These are useful to show the expected results in analysis for things CodeQL can't do yet or would be too hard to model.
 */
module Fixtures {
  /**
   * Adds `AsyncExecute()` in `medik8s/fence-agents-remediation` as a command execution sink.
   */
  private class AsyncExecCommandInjectionSink extends CommandInjection::Sink {
    AsyncExecCommandInjectionSink() {
      exists(Method f |
        f.hasQualifiedName("github.com/medik8s/fence-agents-remediation/pkg/cli", "Executer",
          "AsyncExecute") and
        f.getACall().getArgument(2) = this
      )
    }
  }

  /**
   * Adds `ValidateAgentName()` in `medik8s/fence-agents-remediation` as a tainted path sink.
   */
  private class AgentExistFilePathTraversalSink extends TaintedPath::Sink {
    AgentExistFilePathTraversalSink() {
      exists(Method m |
        m.hasQualifiedName("github.com/medik8s/fence-agents-remediation/pkg/validation",
          "validateAgentExistence", "ValidateAgentName") and
        m.getACall().getAnArgument() = this
      )
    }
  }
}

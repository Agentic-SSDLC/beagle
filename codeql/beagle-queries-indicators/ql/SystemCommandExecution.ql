/**
 * @name Command Execution
 * @description Finds calls that execute a command on the host (from stdlib)
 * @kind problem
 * @problem.severity warning
 * @id go/beagle-queries-indicator/command-exec
 */

/*
 * TODO[pretty]: return information about the type of the command (constant string or variable).
 */

import go
import beagle

from SystemCommandExecution call, FuncDef fdef, DataFlow::Node cmd
where fdef = callNodeToFuncDef(call) and cmd = call.getCommandName()
select call, "Call to $@ in function $@ for command $@", call,
  call.asExpr().(CallExpr).getCalleeName(), fdef, fdef.getName() + "()", cmd,
  getStringOrExpressionValue(cmd)

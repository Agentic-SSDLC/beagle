/**
 * @name AWS interaction function
 * @description AWS load config, session creation, and services interaction
 * @kind problem
 * @problem.severity warning
 * @id go/beagle-queries-indicator/aws-client
 */

import go
import beagle

from InterestingAwsFunction f, CallExpr call, FuncDef callFrom
where call = f.getACall().asExpr() and callFrom = callNodeToFuncDef(DataFlow::exprNode(call))
select call, "Call to an AWS SDK Go Function $@ from function $@", call, call.getCalleeName(),
  callFrom, callFrom.getName() + "()"

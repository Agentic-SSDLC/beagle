/**
 * @name Dangerous SQL function
 * @description Dangerous SQL function for known sink parameters (from stdlib)
 * @kind problem
 * @problem.severity warning
 * @id go/beagle-queries-indicator/dangerous-sql-function
 */

import go
import semmle.go.security.SqlInjectionCustomizations
import beagle

from SqlInjection::Sink sink, DataFlow::CallNode call, FuncDef fdef
where call.getAnArgument() = sink and fdef = callNodeToFuncDef(call)
select sink, "Call to an unsafe SQL method $@ with sink parameter $@ in function $@", call,
  call.getCalleeName(), sink, sink.toString(), fdef, fdef.getName() + "()"

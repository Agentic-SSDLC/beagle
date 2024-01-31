/**
 * @name Http handler definition
 * @description Http handler definitions: `HandleFunc()` and `Handle()` for `net/http`
 * @kind problem
 * @problem.severity info
 * @id go/beagle-queries-indicator/http-handler-definition
 */

import go
import beagle

from Http::RequestHandler handler, DataFlow::CallNode call, FuncDef fdef, DataFlow::ArgumentNode arg
where
  call.getAnArgument() = handler and fdef = callNodeToFuncDef(call) and arg = call.getArgument(0)
select handler, "Definition of a http handler function $@ for path $@ in function $@", handler,
  handler.toString(), arg, getStringOrExpressionValue(arg), fdef, fdef.getName() + "()"

/**
 * @name Http server definition
 * @description Http serve: `ListenAndServe()`, `ListenAndServeTLS()`,
 *              `Serve()`, and `ServeTLS()` for `net/http` functions and
 *              `net/http.Server` methods.
 * @kind problem
 * @problem.severity info
 * @id go/beagle-queries-indicator/http-servers
 */

import go
import beagle

from Function f, DataFlow::CallNode callN, CallExpr call, FuncDef fdef, DataFlow::ArgumentNode arg
where
  f.hasQualifiedName(["net/http", "net/http.Server"],
    ["ListenAndServe", "ListenAndServeTLS", "Serve", "ServeTLS"]) and
  callN = f.getACall() and
  call = callN.getCall() and
  fdef = callNodeToFuncDef(callN) and
  arg = callN.getArgument(0)
select call, "Http server definition: $@ for address $@ in $@", call, call.getCalleeName(), arg,
  getStringOrExpressionValue(arg), fdef, fdef.getName() + "()"

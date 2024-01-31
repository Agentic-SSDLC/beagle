/**
 * @name Http Client Do/Get/Head/Post*
 * @description Http Client retrieval of information.
 * @kind problem
 * @problem.severity info
 * @id go/beagle-queries-indicator/http-client-operations
 */

import go
import beagle

from Http::ClientRequest req, FuncDef fdef, DataFlow::Node url
where fdef = callNodeToFuncDef(req) and url = req.getUrl()
select req, "Http Client usage: $@ for URL (or variable) $@ in function $@", req, req.toString(),
  url, getStringOrExpressionValue(url), fdef, fdef.getName() + "()"

/**
 * @name File system access
 * @description File system access (read, write, creation, deletion, permissions check, temporary files)
 * @kind problem
 * @problem.severity info
 * @id go/beagle-queries-indicator/file-operations
 */

import go
import beagle

from FileSystemAccess fsa, FuncDef fdef, DataFlow::Node path
where fdef = callNodeToFuncDef(fsa) and path = fsa.getAPathArgument()
select fsa, "File system access in function $@: $@ for path $@", fdef, fdef.getName() + "()", fsa,
  fsa.toString(), path, getStringOrExpressionValue(path)

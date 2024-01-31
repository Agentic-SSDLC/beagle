/**
 * @kind path-problem
 * @severity info
 * @id go/beagle-lib/test-customflows-file
 */

import go
import CustomFlows
import FileWriteReadFlow::PathGraph

from FileWriteReadFlow::PathNode source, FileWriteReadFlow::PathNode sink
where FileWriteReadFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "$@ -> $@", source.getNode(), source.getNode().toString(),
  sink.getNode(), sink.getNode().toString()

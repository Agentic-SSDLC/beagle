/**
 * @name Network Listeners
 * @description Network `Listen*()` functions to create listen sockets for TCP,
 *              UDP, Unix, and IP protocols
 * @kind problem
 * @problem.severity info
 * @id go/beagle-queries-indicator/network-listeners
 */

import go
import beagle

class NetListeners extends Function {
  /*
   * The lib does not model listeners, only how listener's reads can output,
   * which makes sense but isn't what we want here. Doing it like so also
   * makes it fast (since DataFlow is slow in comparison).
   */

  NetListeners() {
    this.getPackage().getPath() = "net" and
    this.getName().matches("Listen%")
  }

  int getListenStringArgumentNum() {
    this.getName() =
      [
        "Listen", "ListenIP", "ListenPacket", "ListenTCP", "ListenUDP", "ListenUnix",
        "ListenUnixgram"
      ] and
    result = 1
    or
    this.getName() = ["ListenMulticastUDP", "Listen", "ListenPacket"] and
    result = 2
  }
}

from
  NetListeners listenerFunc, DataFlow::CallNode callNode, CallExpr call, FuncDef fdef,
  DataFlow::Node arg
where
  callNode = listenerFunc.getACall() and
  call = callNode.asExpr() and
  arg = callNode.getArgument(listenerFunc.getListenStringArgumentNum()) and
  fdef = callNodeToFuncDef(callNode)
select call, "Opening a listening socket: $@ for net address $@ in function $@", call,
  listenerFunc.getQualifiedName(), arg, getStringOrExpressionValue(arg), fdef, fdef.getName() + "()"

import go

module Utils {
  /**
   * Returns the name of the function this call was defined in if any.
   */
  FuncDef callNodeToFuncDef(DataFlow::CallNode call) {
    result = call.getRoot().getEnclosingFunction*() and
    result.getName() != ""
  }

  /**
   * Returns the attached string value of the node passed as a parameter.
   * If the string can be resolved it is returned, if it can't, a placeholder-like expression is returned.
   */
  string getStringOrExpressionValue(DataFlow::Node node) {
    /*
     * Attempting to resolve the string's value using dataflow can end up severely hindering the number of results.
     * We don't want this (and it is rather costly to run) so let us focus on what we can have for cheap.
     */
    if node.getStringValue() != ""
    then result = node.getStringValue()
    else result = "[Expression: " + node.toString() + "]"
  }

  Type getTypeAutoDereference(Type t) {
    if t instanceof PointerType
    then result = t.(PointerType).getBaseType()
    else result = t
  }
}

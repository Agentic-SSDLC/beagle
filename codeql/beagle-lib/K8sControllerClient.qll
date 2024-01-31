private import go

module K8sControllerClient {
  private FuncDef getFuncDefFromExpr(Expr e) {
    result = e.(FuncLit) or // Function is defined inline
    result = e.(FunctionName).getTarget().getFuncDecl() // Function is passed by name
  }

  /**
   * A Kubernetes client can define Informers to watch and react to changes in objects.
   * This class models the parameters of the functions that react to changes.
   */
  class K8sClientInformerFunction extends FuncDef {
    K8sClientInformerFunction() {
      exists(DataFlow::MethodCallNode callAddEventHandler, StructLit sl, int i |
        callAddEventHandler
            .getTarget()
            .implements("k8s.io/client-go/tools/cache", ["SharedInformer", "SharedIndexInformer"],
              ["AddEventHandler", "AddEventHandlerWithResyncPeriod"]) and
        sl = callAddEventHandler.getArgument(0).asExpr() and
        sl.getKey(i).(Ident).getName() = ["AddFunc", "UpdateFunc", "DeleteFunc"] and
        this = getFuncDefFromExpr(sl.getValue(i))
      )
      or
      exists(DataFlow::CallNode call, StructLit sl, int i |
        call.getTarget().hasQualifiedName("k8s.io/client-go/tools/cache", "NewInformer") and
        DataFlow::localFlow(DataFlow::exprNode(sl), call.getArgument(3)) and
        sl.getKey(i).(Ident).getName() = ["AddFunc", "UpdateFunc", "DeleteFunc"] and
        this = getFuncDefFromExpr(sl.getValue(i))
      )
      or
      exists(StructLit sl, int i |
        sl.getType().hasQualifiedName("k8s.io/client-go/tools/cache", "Config") and
        sl.getKey(i).(Ident).getName() = "Process" and
        this = getFuncDefFromExpr(sl.getValue(i))
      )
    }

    Parameter getAnInput() {
      result = this.getParameter(_) and result.getType() instanceof EmptyInterfaceType
    }
  }
}

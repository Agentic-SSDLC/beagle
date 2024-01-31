private import go

/**
 * Module to deal with the Reconcile() operations
 */
module K8sControllerReconciler {
  /**
   * The reconcile.Request parameter of Reconcile().
   */
  abstract class ReconcileRequestParameter extends DataFlow::Node { }

  /**
   * Type form, finds only concrete implementations of the Reconcile interface.
   * See https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.15.0/pkg/reconcile#Reconciler
   */
  class ReconcileMethod extends Method {
    ReconcileMethod() {
      exists(Method m |
        m.hasQualifiedName("sigs.k8s.io/controller-runtime/pkg/reconcile.Reconciler", "Reconcile") and
        this.implements(m) and
        not this.isInterfaceMethod() and
        exists(this.getBody())
      )
    }
  }

  /**
   * Function form, see https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.15.0/pkg/reconcile#Func.Reconcile
   */
  class ReconcileFunction extends TypeName {
    ReconcileFunction() {
      exists(TypeEntity te |
        te.hasQualifiedName("sigs.k8s.io/controller-runtime/pkg/reconcile", "Func") and
        this = te.getAReference()
      )
    }
  }

  private class ReconcileFunctionParameterAsNode extends ReconcileRequestParameter {
    ReconcileFunctionParameterAsNode() {
      exists(ConversionExpr ce, FuncLit fl |
        ce.getTypeExpr().(SelectorExpr).getSelector().(TypeName) instanceof ReconcileFunction and
        fl = ce.getOperand() and
        this.asParameter() = fl.getParameter(1) and
        this.asParameter()
            .getType()
            .hasQualifiedName("sigs.k8s.io/controller-runtime/pkg/reconcile", "Request") // Sanity check
      )
    }
  }

  private class ReconcileMethodParameterAsNode extends ReconcileRequestParameter {
    ReconcileMethodParameterAsNode() {
      exists(ReconcileMethod m |
        this.asParameter() = m.getParameter(1) and
        this.asParameter()
            .getType()
            .hasQualifiedName("sigs.k8s.io/controller-runtime/pkg/reconcile", "Request") // Sanity check
      )
    }
  }
}

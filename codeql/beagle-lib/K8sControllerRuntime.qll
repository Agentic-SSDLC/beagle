private import go
import K8sController

module K8sControllerRuntime {
  /**
   * Holds if `call` invokes a function through a package-level variable alias.
   * In controller-runtime, functions like `manager.New` are re-exported as
   * `var NewManager = manager.New` in the top-level package. `CallExpr.getTarget()`
   * only resolves `FunctionName` references, not variables holding function values,
   * so we resolve through `ValueName` instead.
   */
  predicate callsThroughAlias(DataFlow::CallNode call, string pkg, string name) {
    call.asExpr()
        .(CallExpr)
        .getCalleeExpr()
        .(ValueName)
        .getTarget()
        .hasQualifiedName(pkg, name)
  }

  /**
   * Module to deal with the Manager: https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/manager
   */
  module Manager {
    /**
     * A call to `manager.New()` (or `ctrl.NewManager()` which is an alias).
     * Creates a new Manager for creating Controllers.
     */
    class NewManager extends DataFlow::CallNode {
      NewManager() {
        this.getTarget()
            .hasQualifiedName("sigs.k8s.io/controller-runtime/pkg/manager", "New")
        or
        callsThroughAlias(this, "sigs.k8s.io/controller-runtime", "NewManager")
      }
    }

    /**
     * A call to `builder.ControllerManagedBy()` (or `ctrl.NewControllerManagedBy()`).
     * Creates a new controller builder from a Manager.
     */
    class ControllerManagedBy extends DataFlow::CallNode {
      ControllerManagedBy() {
        this.getTarget()
            .hasQualifiedName("sigs.k8s.io/controller-runtime/pkg/builder",
              "ControllerManagedBy")
        or
        callsThroughAlias(this, "sigs.k8s.io/controller-runtime", "NewControllerManagedBy")
      }
    }
  }

  /**
   * Module to deal with the Builder: https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/builder
   */
  module Builder {
    /**
     * For the following methods:
     * func (blder *Builder) For(object client.Object, opts ...ForOption) *Builder
     * func (blder *Builder) Owns(object client.Object, opts ...OwnsOption) *Builder
     * func (blder *Builder) Watches(object client.Object, eventHandler handler.EventHandler, opts ...WatchesOption) *Builder
     * func (blder *Builder) WatchesMetadata(object client.Object, eventHandler handler.EventHandler, opts ...WatchesOption) *Builder
     */
    private class BuilderWatchOps extends K8sController::Builder::ResourceWatchOperation,
      DataFlow::MethodCallNode
    {
      BuilderWatchOps() {
        this.getTarget()
            .implements("sigs.k8s.io/controller-runtime/pkg/builder", ["Builder", "TypedBuilder"],
              ["For", "Owns", "Watches", "WatchesMetadata"])
      }
    }

    /**
     * For method: func (blder *Builder) Named(name string) *Builder
     */
    class Named extends DataFlow::MethodCallNode {
      Named() {
        this.getTarget()
            .implements("sigs.k8s.io/controller-runtime/pkg/builder", "Builder", "Named")
      }

      DataFlow::Node getControllerName() { result = this.getArgument(0) }
    }

    /*
     * Not implemented:
     * func (blder *Builder) WatchesRawSource(src source.Source, eventHandler handler.EventHandler, opts ...WatchesOption) *Builder
     * func (blder *Builder) WithEventFilter(p predicate.Predicate) *Builder
     * func (blder *WebhookBuilder) WithDefaulter(defaulter admission.CustomDefaulter) *WebhookBuilder
     * func (blder *WebhookBuilder) WithValidator(validator admission.CustomValidator) *WebhookBuilder
     */

    /**
     * For method: func (blder *WebhookBuilder) For(apiType runtime.Object) *WebhookBuilder
     */
    private class WebhookBuilderFor extends K8sController::Builder::WebhookResourceWatchOperation {
      WebhookBuilderFor() {
        this.getTarget()
            .implements("sigs.k8s.io/controller-runtime/pkg/builder", "WebhookBuilder", "For")
      }
    }
  }
}

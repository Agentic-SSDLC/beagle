/**
 * Provides classes for working with Kubernetes Controllers concepts such as resources/CRDs
 */

private import go

/** Provides classes for modeling Kubernetes Controller related API */
module K8sController {
  abstract class ResourceWatchOperationGeneric extends DataFlow::CallNode { }

  /** Provides classes for modeling Kubernetes Controller Builder related API and resources */
  module Builder {
    /**
     * An expression representing the declaration of a resource to watch by the controller.
     *
     * Extend this class to model new APIs. If you want to refine existing API models, extend `K8sController::ResourceWatchOperation` instead.
     */
    abstract class ResourceWatchOperation extends ResourceWatchOperationGeneric,
      DataFlow::MethodCallNode
    { }

    /**
     * An expression representing the declaration of a resource to watch by the webhook.
     *
     * Extend this class to model new APIs. If you want to refine existing API models, extend `K8sController::WebhookResourceWatch` instead.
     */
    abstract class WebhookResourceWatchOperation extends ResourceWatchOperation,
      DataFlow::MethodCallNode
    { }
  }

  /**
   * An expression representing the declaration of a resource to watch by the controller.
   *
   * Extend this class to refine existing API models. If you want to model new APIs, extend `K8sController::Builder::ResourceWatchOperation` instead.
   */
  class ResourceWatchOperation extends DataFlow::MethodCallNode instanceof Builder::ResourceWatchOperation
  { }

  /**
   * An expression representing the declaration of a resource to watch by the controller.
   *
   * Extend this class to refine existing API models. If you want to model new APIs, extend `K8sController::Builder::ResourceWatchOperation` instead.
   */
  class WebhookResourceWatchOperation extends DataFlow::MethodCallNode instanceof Builder::WebhookResourceWatchOperation
  { }

  /**
   * Provides classes for modeling Kubernetes Controller API and resources.
   * Some controllers use this instead of leveraging the Builder.
   * We do concrete implementations for this since the API for the Controller type is rather limited.
   */
  module Controller {
    /**
     * Simple taint configuration to try and obtain the name of the Controller created by New().
     */
    private module ControllerNameTaintConfig implements DataFlow::ConfigSig {
      predicate isSource(DataFlow::Node node) { node.asExpr() instanceof StringLit }

      predicate isSink(DataFlow::Node node) { exists(New callnew | callnew.getArgument(0) = node) }
    }

    module ControllerNameFlow = TaintTracking::Global<ControllerNameTaintConfig>;

    /**
     * An expression representing the creation of a Controller (without using Builder).
     */
    class New extends DataFlow::CallNode {
      New() {
        this.getTarget().hasQualifiedName("sigs.k8s.io/controller-runtime/pkg/controller", "New")
      }
    }

    /**
     * An expression representing the declaration of a resource to watch by the controller (without using Builder).
     */
    class Watch extends ResourceWatchOperationGeneric, DataFlow::MethodCallNode {
      Watch() {
        this.getTarget()
            .implements("sigs.k8s.io/controller-runtime/pkg/controller", "Controller", "Watch")
      }
    }
  }
}

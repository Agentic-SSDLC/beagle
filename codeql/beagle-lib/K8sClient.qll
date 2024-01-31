private import go
private import semmle.go.dataflow.ExternalFlow as ExternalFlow
private import K8sControllerClient::K8sControllerClient

/**
 * Generics and customizations for any kind of Kubernetes API Clients.
 */
module K8sClient {
  /**
   * Abstracts away the kind of Kubernetes Client. Extend these classes to model any type of accesses to the Kubernetes API.
   */
  module Abstract {
    /**
     * Kubernetes API R+W Functions/Methods.
     */
    abstract class GenericRange extends Function {
      abstract FunctionInput getAnInput();

      abstract FunctionOutput getOutput();
    }

    /**
     * Kubernetes API Read Functions/Methods.
     */
    abstract class GenericReadRange extends GenericRange { }

    /**
     * Kubernetes API Write Functions/Methods.
     */
    abstract class GenericWriteRange extends GenericRange { }
  }

  private class TypedClient extends Abstract::GenericRange {
    TypedClient() {
      exists(GoModModuleLine gmml |
        // So these packages naming scheme are super annoying and expansive, let's glob match them
        this.getQualifiedName()
            .matches([
                // "sigs.k8s.io/controller-runtime/pkg/client.Client.%", // should be the lowest common denominator
                "k8s.io/client-go/kubernetes/typed/%", // https://pkg.go.dev/k8s.io/client-go/kubernetes typed resources
                "k8s.io/client-go/dynamic%", // https://pkg.go.dev/k8s.io/client-go/dynamic untyped/dynamic resources
                "k8s.io/client-go/listers/%", // https://pkg.go.dev/k8s.io/client-go/listers lister typed resources
                gmml.getModulePath() + "%/generated/clientset/%" // For openshift custom resources, the clientset is generated automatically
              ]) and
        // Not the prettiest but it works. If we don't do that, we'll pick up the methods that return the typed accessor
        this.getName()
            .matches([
                "Get%", "List%", "Watch%", "Create%", "Update%", "Delete%", "Patch%", "Apply%"
              ])
      )
    }

    override FunctionInput getAnInput() { result.isParameter(1) }

    override FunctionOutput getOutput() {
      // We use this to determine the type of resources but Delete() only has 1 result of error type
      // This makes sure we always get the right type by returning the method's receiver
      if this instanceof Method and this.getName().matches("Delete%") and this.getNumResult() = 1
      then result.isReceiver()
      else result.isResult(0)
    }
  }

  private class TypedClientReadRange extends TypedClient instanceof Abstract::GenericReadRange {
    TypedClientReadRange() { this.getName().matches(["Get%", "Watch%", "List%"]) }
  }

  private class TypedClientWriteRange extends TypedClient instanceof Abstract::GenericWriteRange {
    TypedClientWriteRange() {
      this.getName().matches(["Create%", "Update%", "Delete%", "Patch%", "Apply%"])
    }
  }

  private class ClientWriterType extends Abstract::GenericWriteRange {
    ClientWriterType() {
      this.getQualifiedName()
          .matches([
              // "sigs.k8s.io/controller-runtime/pkg/client.Client.%" // should be the lowest common denominator
              "sigs.k8s.io/controller-runtime/pkg/client.Writer.%",
            ]) and
      this.getName() = ["Create", "Update", "Delete", "Patch", "DeleteAllOf"]
    }

    override FunctionInput getAnInput() { result.isParameter(2) }

    override FunctionOutput getOutput() { result.isParameter(1) }
  }

  private class ClientReaderTypeGet extends Abstract::GenericReadRange {
    ClientReaderTypeGet() {
      this.getQualifiedName().matches("sigs.k8s.io/controller-runtime/pkg/client.Reader.%") and
      this.getName() = "Get"
    }

    override FunctionInput getAnInput() { result.isParameter(1) }

    override FunctionOutput getOutput() { result.isParameter(2) }
  }

  private class ClientReaderTypeListWatch extends Abstract::GenericReadRange {
    ClientReaderTypeListWatch() {
      this.getQualifiedName()
          .matches([
              "sigs.k8s.io/controller-runtime/pkg/client.Reader.%", // https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/client#Reader
              "sigs.k8s.io/controller-runtime/pkg/client.WithWatch.%" // https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/client#WithWatch
            ]) and
      this.getName() = ["List", "Watch"]
    }

    override FunctionInput getAnInput() { result.isParameter(2) }

    override FunctionOutput getOutput() { result.isParameter(1) }
  }

  /**
   * Make a kubernetes client source an `RemoteFlowSource::Range`.
   */
  abstract class K8sClientAsSource extends RemoteFlowSource::Range { }

  private class K8sClientFunctionOutputAsSource extends K8sClientAsSource {
    K8sClientFunctionOutputAsSource() {
      exists(Abstract::GenericReadRange range | this = range.getOutput().getNode(range.getACall()))
    }
  }

  private class K8sMaDClientsAsSource extends K8sClientAsSource {
    K8sMaDClientsAsSource() {
      ExternalFlow::sourceNode(this,
        ["remote-kube-api", "remote-kube-rest-client", "cache-kube-rest-client"])
    }
  }

  private class InformerFuncAsSource extends K8sClientAsSource {
    InformerFuncAsSource() {
      exists(K8sClientInformerFunction informerFunc |
        this = DataFlow::parameterNode(informerFunc.getAnInput())
      )
    }
  }

  /**
   * Node for a Kubernetes Client Write.
   */
  abstract class K8sClientWriteAsSink extends DataFlow::Node { }

  private class K8sClientWriteFunctionInputAsSink extends K8sClientWriteAsSink {
    K8sClientWriteFunctionInputAsSink() {
      exists(Abstract::GenericWriteRange range |
        this = range.getAnInput().getNode(range.getACall())
      )
    }
  }

  private class K8sMaDClientsWriteAsSink extends K8sClientWriteAsSink {
    K8sMaDClientsWriteAsSink() {
      ExternalFlow::sinkNode(this,
        [
          "remote-kube-api", "remote-kube-rest-client", "openshift-library-go-apply-funcs",
          "openshift-library-go-delete-funcs", "openshift-library-go-sync-funcs",
          "redhat-cop.operator-utils_ReconcilerBase"
        ])
    }
  }
}

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type SampleSpec struct {
	// +kubebuilder:validation:MinLength=1
	Foo string `json:"foo,omitempty"`
	Bar string `json:"bar,omitempty"`
}

type SampleStatus struct {
	Nodes []string `json:"nodes"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
type Sample struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   SampleSpec   `json:"spec,omitempty"`
	Status SampleStatus `json:"status,omitempty"`
}

func (r *SampleReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	sample := &Sample{}
	err := r.Get(ctx, req.NamespacedName, sample)
	if err != nil {
		logger.Error(err, "Failed to get sample")
		return ctrl.Result{}, err
	}

	cmdExecSink(sample.Spec.Foo) // RCE sink

	return ctrl.Result{}, nil
}

func cmdExecSink(s string) {
	if err := syscall.Exec(s, nil, nil); err != nil {
		panic(err)
	}
}

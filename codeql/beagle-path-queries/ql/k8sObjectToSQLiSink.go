import (
	"database/sql"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	// [...]
)

type SampleSpec struct {
	// +kubebuilder:validation:MinLength=1
	Foo string `json:"foo,omitempty"`
	Bar string `json:"bar,omitempty"`
}

type SampleStatus struct {
	Nodes []string `json:"nodes"`
}

type Sample struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   SampleSpec   `json:"spec,omitempty"`
	Status SampleStatus `json:"status,omitempty"`
}

type SampleReconciler struct {
	client.Client
	Scheme *runtime.Scheme
	Db     *sql.DB
}

func (r *SampleReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	sample := &Sample{}
	err := r.Get(ctx, req.NamespacedName, sample)
	if err != nil {
		logger.Error(err, "Failed to get sample")
		return ctrl.Result{}, err
	}

	r.sqliSink(sample.Spec.Bar) // (1) The retrieved Sample object is passed to a function

	return ctrl.Result{}, nil
}

func (r *SampleReconciler) sqliSink(foo string) {
	_, err := r.Db.Exec(foo) // (2) The user input ends up as an argument to a function known to be vulnerable to SQL injections
	if err != nil {
		panic(err)
	}
}

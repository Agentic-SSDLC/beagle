import (
	"github.com/redhat-cop/operator-utils/pkg/util/templates"
	"text/template"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	// [...]
)

const yamlTemplateStr = `[...]`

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
}

func (r *SampleReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	sample := &Sample{}
	err := r.Get(ctx, req.NamespacedName, sample)
	if err != nil {
		logger.Error(err, "Failed to get sample")
		return ctrl.Result{}, err
	}

	t, _ := template.New("example").Parse(yamlTemplateStr)
	processedTemplate, _ := templates.ProcessTemplate(context.TODO(), sample.Spec.Foo, t)
	_ = r.client.Create(context.Background(), processedTemplate)

	return ctrl.Result{}, nil
}

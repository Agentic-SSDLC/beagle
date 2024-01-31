package main

import (
	"context"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	typedcorev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
	"os/exec"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

type fakeReconciler struct {
	client.Client
}

func (fr *fakeReconciler) Reconcile(ctx context.Context, request reconcile.Request) (reconcile.Result, error) {
	var pod v1.Pod
	fr.Get(ctx, request.NamespacedName, &pod, nil)
	exec.Command(pod.Spec.Containers[0].Command[0]) // artificial sink
	return reconcile.Result{}, nil
}

func (fr *fakeReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).Complete(fr)
}

func main() {
	// Test for simple typed clients
	typedClient, _ := typedcorev1.NewForConfig(&rest.Config{})
	var pod *v1.Pod
	pod, _ = typedClient.Pods("namespace").Get(context.TODO(), "podname", metav1.GetOptions{})
	exec.Command(pod.Spec.Containers[0].Command[0]) // artificial sink

	// test for mgr generic client
	mgr, _ := ctrl.NewManager(&rest.Config{}, manager.Options{})
	var fr fakeReconciler
	fr.SetupWithManager(mgr)
}


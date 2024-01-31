package main

import (
	"context"
	"os"

	v1 "k8s.io/api/core/v1"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

type myReconciler struct {
	client.Client
}

func (r *myReconciler) Reconcile(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
	return reconcile.Result{}, nil
}

// BAD: empty Options{}, no DefaultNamespaces
func setupNoScoping() {
	mgr, _ := ctrl.NewManager(&rest.Config{}, manager.Options{})
	ctrl.NewControllerManagedBy(mgr).
		For(&v1.Pod{}).
		Owns(&v1.ConfigMap{}).
		Complete(&myReconciler{})
}

// BAD: Cache set but no DefaultNamespaces
func setupCacheNoDefaultNS() {
	mgr, _ := ctrl.NewManager(&rest.Config{}, manager.Options{
		Cache: cache.Options{
			DefaultLabelSelector: nil,
		},
	})
	ctrl.NewControllerManagedBy(mgr).
		For(&v1.Service{}).
		Complete(&myReconciler{})
}

// GOOD: DefaultNamespaces in struct literal directly at call site
func setupWithScoping() {
	mgr, _ := ctrl.NewManager(&rest.Config{}, manager.Options{
		Cache: cache.Options{
			DefaultNamespaces: map[string]cache.Config{
				"my-ns": {},
			},
		},
	})
	ctrl.NewControllerManagedBy(mgr).
		For(&v1.Pod{}).
		Owns(&v1.ConfigMap{}).
		Complete(&myReconciler{})
}

// GOOD: DefaultNamespaces set in struct literal, passed via intermediate variable
// (cluster-api pattern — was Rule A false positive)
func setupScopedViaVariable() {
	opts := manager.Options{
		Cache: cache.Options{
			DefaultNamespaces: map[string]cache.Config{
				"ns1": {},
			},
		},
	}
	mgr, _ := ctrl.NewManager(&rest.Config{}, opts)
	ctrl.NewControllerManagedBy(mgr).
		For(&v1.Pod{}).
		Complete(&myReconciler{})
}

// BAD: Options{} without DefaultNamespaces, conditionally set via field mutation
// (rabbitmq-cluster-operator pattern — runtime escape hatch)
func setupDynamicScoping() {
	options := manager.Options{}
	ns := os.Getenv("WATCH_NAMESPACE")
	if ns != "" {
		options.Cache.DefaultNamespaces = map[string]cache.Config{ns: {}}
	}
	mgr, _ := ctrl.NewManager(&rest.Config{}, options)
	ctrl.NewControllerManagedBy(mgr).
		For(&v1.ConfigMap{}).
		Complete(&myReconciler{})
}

// BAD: zero-value variable, no struct literal at all
// (operator-sdk helm pattern)
func setupZeroValueOptions() {
	var options manager.Options
	mgr, _ := ctrl.NewManager(&rest.Config{}, options)
	ctrl.NewControllerManagedBy(mgr).
		For(&v1.Service{}).
		Complete(&myReconciler{})
}

// BAD: unscoped Options via intermediate variable
func setupUnscopedViaVariable() {
	opts := manager.Options{
		Cache: cache.Options{
			DefaultLabelSelector: nil,
		},
	}
	mgr, _ := ctrl.NewManager(&rest.Config{}, opts)
	ctrl.NewControllerManagedBy(mgr).
		For(&v1.Node{}).
		Complete(&myReconciler{})
}

func main() {
	setupNoScoping()
	setupCacheNoDefaultNS()
	setupWithScoping()
	setupScopedViaVariable()
	setupDynamicScoping()
	setupZeroValueOptions()
	setupUnscopedViaVariable()
}

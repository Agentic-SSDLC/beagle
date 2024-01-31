package main

import (
	"context"

	appsv1 "k8s.io/api/apps/v1"
	v1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// ---------------------------------------------------------------------------
// Reconciler with For/Owns/Watches registrations
// ---------------------------------------------------------------------------

type myReconciler struct {
	client.Client
}

func (r *myReconciler) Reconcile(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
	// --- TRUE POSITIVES: types with NO informer anywhere ---

	// TP1: Get on Node — not in any For/Owns/Watches/ByObject/DisableFor
	node := &v1.Node{}
	r.Get(ctx, req.NamespacedName, node) // $ result

	// TP2: Get on ClusterRole — not watched
	cr := &rbacv1.ClusterRole{}
	r.Get(ctx, req.NamespacedName, cr) // $ result

	// TP3: List on RoleBindingList — RoleBinding not watched
	rbList := &rbacv1.RoleBindingList{}
	r.List(ctx, rbList) // $ result

	// TP4: List on ServiceAccountList — ServiceAccount not watched
	saList := &v1.ServiceAccountList{}
	r.List(ctx, saList) // $ result

	// --- FALSE-POSITIVE SUPPRESSION: Get on a type in For/Owns/Watches ---

	// FP1: Get on Pod — type is in For()
	pod := &v1.Pod{}
	r.Get(ctx, req.NamespacedName, pod)

	// FP2: Get on ConfigMap — type is in Owns()
	cm := &v1.ConfigMap{}
	r.Get(ctx, req.NamespacedName, cm)

	// FP3: Get on Secret — type is in Watches()
	secret := &v1.Secret{}
	r.Get(ctx, req.NamespacedName, secret)

	// --- FALSE-POSITIVE SUPPRESSION: List with FooList where Foo is watched ---

	// FP4: List PodList — Pod is in For(), same informer
	podList := &v1.PodList{}
	r.List(ctx, podList)

	// FP5: List ConfigMapList — ConfigMap is in Owns(), same informer
	cmList := &v1.ConfigMapList{}
	r.List(ctx, cmList)

	// FP6: List SecretList — Secret is in Watches(), same informer
	secretList := &v1.SecretList{}
	r.List(ctx, secretList)

	return reconcile.Result{}, nil
}

func setupController() {
	mgr, _ := ctrl.NewManager(&rest.Config{}, manager.Options{})
	ctrl.NewControllerManagedBy(mgr).
		For(&v1.Pod{}).
		Owns(&v1.ConfigMap{}).
		Watches(&v1.Secret{}, nil).
		Complete(&myReconciler{})
}

// ---------------------------------------------------------------------------
// TRUE NEGATIVE: GetAPIReader bypasses cache — no informer created
// ---------------------------------------------------------------------------

type apiReaderReconciler struct {
	client.Client
	apiReader client.Reader
}

func (r *apiReaderReconciler) Reconcile(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
	// TN1: Get via bare Reader (mgr.GetAPIReader()) — goes to API server, no informer
	node := &v1.Node{}
	r.apiReader.Get(ctx, req.NamespacedName, node)

	return reconcile.Result{}, nil
}

// ---------------------------------------------------------------------------
// TRUE NEGATIVE: ByObject and DisableFor suppress invisible informers
// ---------------------------------------------------------------------------

func setupByObjectAndDisableFor() {
	mgr, _ := ctrl.NewManager(&rest.Config{}, manager.Options{
		Cache: cache.Options{
			ByObject: map[client.Object]cache.ByObject{
				&appsv1.Deployment{}: {},
			},
		},
		Client: client.Options{
			Cache: &client.CacheOptions{
				DisableFor: []client.Object{
					&appsv1.StatefulSet{},
				},
			},
		},
	})
	_ = mgr
}

type byObjectReconciler struct {
	client.Client
}

func (r *byObjectReconciler) Reconcile(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
	// TN2: Get on Deployment — type is in ByObject
	dep := &appsv1.Deployment{}
	r.Get(ctx, req.NamespacedName, dep)

	// TN3: Get on StatefulSet — type is in DisableFor (goes to API server)
	ss := &appsv1.StatefulSet{}
	r.Get(ctx, req.NamespacedName, ss)

	// TN4: List DeploymentList — Deployment is in ByObject, same informer
	depList := &appsv1.DeploymentList{}
	r.List(ctx, depList)

	return reconcile.Result{}, nil
}

// ---------------------------------------------------------------------------
// Embedded client.Client with shadowing field (tests fallback detection)
// ---------------------------------------------------------------------------

type shadowedReconciler struct {
	client.Client
	Scheme *runtime.Scheme
}

func (r *shadowedReconciler) Reconcile(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
	// TP5: Get on Node — receiver has embedded client.Client but Scheme field
	// shadows the promoted Scheme() method, breaking implements() check.
	// The embedded-field fallback should still detect this as cache-backed.
	node := &v1.Node{}
	r.Get(ctx, req.NamespacedName, node) // $ result

	return reconcile.Result{}, nil
}

// ---------------------------------------------------------------------------
// TRUE NEGATIVE: client.New() creates a non-cached direct client
// ---------------------------------------------------------------------------

type directClientUser struct {
	directClient client.Client
}

func (d *directClientUser) doGet(ctx context.Context) {
	// TN5: Get via client.New() — goes directly to API server, no informer
	node := &v1.Node{}
	d.directClient.Get(ctx, client.ObjectKey{}, node)
}

func setupDirectClient() {
	c, _ := client.New(&rest.Config{}, client.Options{})
	d := &directClientUser{directClient: c}
	d.doGet(context.TODO())
}

func main() {
	setupController()
	setupByObjectAndDisableFor()
	setupDirectClient()
}

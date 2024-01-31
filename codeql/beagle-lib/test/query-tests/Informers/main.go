package main

import (
	"fmt"
	"golang.org/x/net/context"
	apicorev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/tools/cache"
	fcache "k8s.io/client-go/tools/cache/testing"
	"time"
)

func externalFunc(obj interface{}) {
	fmt.Printf("%+v", obj)
}

func externalProcessFunc(obj interface{}, isInInitialList bool) error {
	externalFunc(obj)
	return nil
}

/**
 * 3 ways to define and configure informer functions
 */
func main() {
	// Using cache.NewInformer
	_, controller := cache.NewInformer(
		fcache.NewFakeControllerSource(),
		&apicorev1.Pod{},
		time.Millisecond*100,
		cache.ResourceEventHandlerDetailedFuncs{
			AddFunc: func(obj interface{}, isInInitialList bool) {
				fmt.Printf("%+v\n", obj)
			},
			DeleteFunc: externalFunc,
		},
	)

	stop := make(chan struct{})
	defer close(stop)
	go controller.Run(stop)

	// Using informers factory
	var ctx context.Context
	factory := informers.NewSharedInformerFactoryWithOptions(nil, time.Second*30, informers.WithNamespace(""))
	informer := factory.Core().V1().ConfigMaps().Informer()

	_, err := informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: externalFunc,
		UpdateFunc: func(oldObj, newObj interface{}) {
			fmt.Printf("%+v\n", oldObj)
			fmt.Printf("%+v\n", newObj)
		},
		DeleteFunc: externalFunc,
	})
	if err != nil {
		panic(err)
	}

	factory.Start(ctx.Done())

	// Using Config
	cfg := &cache.Config{
		Process:    externalProcessFunc,
		ObjectType: &apicorev1.Pod{},
	}

	go cache.New(cfg).Run(stop)
}

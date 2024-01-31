/**
 * @name Kubernetes Controller Builder Webhook watch operations for resource (Simple version)
 * @description [Kubernetes Controller `builder.WebhookBuilder`](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/builder#WebhookBuilder)
 *              This will not attempt to resolve webhooks watched types and is best used to identify false negatives.
 * @kind problem
 * @problem.severity info
 * @id go/beagle-queries-indicator/kubernetes-controller-builder-webhook-watches-simple
 */

import go
import beagle

from K8sController::WebhookResourceWatchOperation obsCall, FuncDef fdef
where fdef = callNodeToFuncDef(obsCall)
select obsCall, "Kubernetes Controller Builder Webhook calls $@ to watch resource declared in $@",
  obsCall, obsCall.getCalleeName() + "()", fdef, fdef.getName() + "()"

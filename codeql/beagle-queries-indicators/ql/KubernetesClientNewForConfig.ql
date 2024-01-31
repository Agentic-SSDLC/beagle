/**
 * @name Kubernetes Client configuration through NewForConfig functions
 * @description Kubernetes Client `NewForConfig*()` allow passing a struct to
 *              describe how the client should connect to the cluster. This
 *              structure contains a field that allows for configuring a
 *              command to dynamically retrieve credentials for the cluster to
 *              connect to. *This function is called by many operators without
 *              security risk. There is no associated risk unless the content
 *              of the structure can be manipulated, see
 *              `go/beagle-path-queries/k8s-object-to-k8sclient-newforconfig`
 *              for this.*
 * @kind problem
 * @problem.severity info
 * @id go/beagle-queries-indicator/kubernetes-client-newforconfig
 */

import go
import beagle

from DataFlow::CallNode call, FuncDef fdef
where
  call.getTarget() instanceof KubernetesClientNewFromConfig and
  fdef = callNodeToFuncDef(call) and
  not fdef.getName().matches("NewForConfig%") // the functions call each other to factorize setup
select call, "Call to $@ from $@", call, call.getCalleeName() + "()", fdef, fdef.getName() + "()"

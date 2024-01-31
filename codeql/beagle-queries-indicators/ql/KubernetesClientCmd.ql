/**
 * @name Kubernetes ClientCmd from Configuration
 * @description Kubernetes ClientCmd new client functions allow passing the
 *              full `.kubeconfig` configuration file. This file allows
 *              executing arbitrary shell commands when trying to obtain
 *              credentials.
 * @kind problem
 * @problem.severity warning
 * @id go/beagle-queries-indicator/kubernetes-clientcmd
 */

import go
import semmle.go.dataflow.ExternalFlow
import beagle

from DataFlow::Node n, CallExpr call, FuncDef fdef
where
  sinkNode(n, "kubernetes-clientcmd") and
  call = n.asExpr().getParent() and
  fdef = callNodeToFuncDef(DataFlow::exprNode(call))
select call, "Call to $@ from $@", call, call.getCalleeName(), fdef, fdef.getName() + "()"

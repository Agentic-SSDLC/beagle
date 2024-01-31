/**
 * @name Template Processing
 * @description Operators utility package has methods to process a YAML template into OpenShift/Kubernetes API objects. Stdlib has the same with `text/template.Execute*()` functions.
 *              Both of these functions are unfit to safely process YAML, injections and truncation can happen.
 *              If an attacker can control the template or data used for its evaluation, he will be able to partially control the output, which can be a Kubernetes object.
 *              See `/beagle-lib/ext/github.com.redhat-cop.operator-utils.pkg.util.templates.model.yml` and stdlib's `template.Execute*()` functions for details.
 *              The rule id `go/beagle-path-queries/k8s-object-to-operators-template-sink` will check if data coming from a Kubernetes object is used either as a template or as data to fill the template.
 * @kind problem
 * @problem.severity warning
 * @id go/beagle-queries-indicator/template-instantiation
 */

import go
import beagle

from DataFlow::Node n, CallExpr call, FuncDef fdef, TemplateInstantiation::Range templateExec
where
  templateExec.getADataArgument() = n and
  call = n.asExpr().getParent() and
  fdef = callNodeToFuncDef(DataFlow::exprNode(call))
select call, "Call to $@ from $@", call, call.getTarget().getQualifiedName() + "()", fdef,
  fdef.getName() + "()"

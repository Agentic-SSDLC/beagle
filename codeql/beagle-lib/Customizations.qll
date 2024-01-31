private import go

/**
 * Customize `TemplateInstantiation::Range` for
 * `github.com/redhat-cop/operator-utils/pkg/util/templates`
 * `ProcessTemplate()` and `ProcessTemplateArray()`.
 */
module BeagleCustomizations {
    private class RHCOPTemplateInstantiation extends TemplateInstantiation::Range, DataFlow::CallNode {
    RHCOPTemplateInstantiation() {
        this.getTarget()
            .hasQualifiedName("github.com/redhat-cop/operator-utils/pkg/util/templates",
            ["ProcessTemplate", "ProcessTemplateArray"])
    }

    override DataFlow::Node getTemplateArgument() { result = this.getArgument(2) }

    override DataFlow::Node getADataArgument() { result = this.getArgument(1) }
    }
}

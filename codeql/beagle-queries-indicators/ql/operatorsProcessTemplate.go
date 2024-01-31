package main

import (
	"context"
	"text/template"

	"github.com/redhat-cop/operator-utils/pkg/util/templates"
)

const yamlTemplateStr = `[...]`

type UserInputs struct {
	Value string
}

func (r *SampleReconciler) processUserInputs(inputs UserInputs) error {
	t, _ := template.New("example").Parse(yamlTemplateStr)
	processedTemplate, _ := templates.ProcessTemplate(context.TODO(), inputs, t)
	_ = r.client.Create(context.Background(), processedTemplate)
}

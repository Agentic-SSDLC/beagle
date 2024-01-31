CodeQL Security Queries
=======================

Security-focused queries to find vulnerabilities and weaknesses in operators.
These queries build upon the "indicaors" query set and the standard library.

[Link to main doc](https://docs.google.com/document/d/1DWQynyVVI73DU4ECphuNygovAg4OXafNxH5qEJ6Mp20/edit#heading=h.c1qbeye1hj61)

# Sources and Sinks

- K8s object to command execution sink: [`K8sObjectToCmdSink.ql`](codeql/beagle-path-queries/ql/K8sObjectToCmdSink.ql) (tested with https://github.com/openshift/hive)
- K8s object to "operators-template"-style of object definition: [`K8sObjectToOperatorsProcessTemplate.ql`](codeql/beagle-path-queries/ql/K8sObjectToOperatorsProcessTemplate.ql) (tested with https://github.com/openshift/must-gather-operator)
- K8s object to SQL injection sink: [`K8sObjectToSQLiSink.ql`](codeql/beagle-path-queries/ql/K8sObjectToSQLiSink.ql) (tested with `sample-openshift-operator`)
- K8s object to K8s object creation or update: [`K8sObjectToCreatedK8sObject.ql`](codeql/beagle-path-queries/ql/K8sObjectToCreatedK8sObject.ql)
- K8s object to filename, file content, or template execution: [`K8sObjectToFileOps.ql`](codeql/beagle-path-queries/ql/K8sObjectToFileOps.ql)

# Other

- [ ] Queries to identify DoS by direct access to an optional field without
      checking it exists (like https://issues.redhat.com/browse/OSD-20582)

# Help / Resources

Identify why a path isn't working by exploring forward from a source: https://codeql.github.com/docs/writing-codeql-queries/debugging-data-flow-queries-using-partial-flow/
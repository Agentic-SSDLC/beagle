Beagle helps you get a clear notion of what Kubernetes resources the operator interacts with, what its attack surface looks like, whether it has webhooks configured, and whether there are vulnerable code paths from external inputs to known-vulnerable functions.

Scan results can be browsed through Beagle’s web UI for quick filtering and exploration, or in more detail via the hosted VSCode instance. Additionally, all scan results can be downloaded for offline inspection in your own VSCode environment, making it easy to perform thorough analysis and reporting.

Additionally, Beagle allows aggregating Operators per offering for easier browsing. These aggregations are sourced from an external SBOM API when configured.

Beagle is useful for pentesters to understand where a Kubernetes Resource is created, from which data, and which operators react/make changes to the resources.

To provide information about the rules, use the `list_rules` tool, you should always start there. This contains the information about rules' severity. Rules and results should always be printed with their associated severity.
For general exploration of results, use the `list_results` tool.
Use `rule_results_for_project` to obtain scanner results for a project for a single given Rule Id (or a Rule Id containing the search string). Make this the preffered option when investigating one ruleId per project.
To get the full scans results for one unique project, use the `get_sarif` tool, the document returned is big, use `` whenever possible.
Use `find_controllers_for_resource` to find controllers that interacts with a given resource.
Use `list_offerings` to get a list of "offerings" a project is linked to. Projects can belong to different offerings. Offerings are made of several projects.

A regular workflow for a user is to search for one or a list of operators, once the operator is found (1) the list of rules and their information should be downloaded and (2) the SARIF file containing all the scan results must be downloaded and its information presented to the user.
When exploring results for a particular operator, you should always encourage users to have source code open for exploration. You may assist users in exploring the code base of operators. 
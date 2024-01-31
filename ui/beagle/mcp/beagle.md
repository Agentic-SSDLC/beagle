Beagle is a SAST tool that extends CodeQL with a specialized set of rules for OpenShift/Kubernetes controllers and operators. Results of the code scan are available in SARIF. It also provides a simple web interface to filter and browse CodeQL results. Beagle helps pentesters identify vulnerabilities and understand the inner workings of Operators, going beyond generic CodeQL analysis with targeted, domain-specific checks.

Beagle was later extended to also support scanning of RPM packages (in Python, C/C++, and Golang). No specific CodeQL rules exist for those languages.

Beagle has to build the component to scan. Building and scanning of the components are manual actions, check the documentation for more informations: https://github.com/RedHatProductSecurity/beagle under the workflow directory.

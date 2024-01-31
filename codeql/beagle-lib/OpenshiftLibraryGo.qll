/**
 * Everything under https://pkg.go.dev/github.com/openshift/library-go
 */

private import go

module OpenshiftLibraryGo {
  /*
   *    // LDAP stuff: https://pkg.go.dev/github.com/openshift/library-go/pkg/security
   *    class LdapQuerySink extends LdapSink {
   *        // TODO: for now, LdapSink is defined in an experimental library that isn't a pack, so we can't import it.
   *    }
   */

  module Pkg {
    module Operator {
      module Resource {
        module ResourceApply {
          // Apply*() functions are modeled as a MaD with kind "openshift-library-go-apply-funcs"
          // Delete*() functions are modeled as a MaD with kind "openshift-library-go-delete-funcs"
          // Sync*() functions are modeled as a MaD with kind "openshift-library-go-sync-funcs"
        }
      }
    }
  }
}

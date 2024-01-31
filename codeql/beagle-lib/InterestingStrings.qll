private import go

module InterestingStrings {
  abstract class InterestingStringLiteral extends StringLit { }

  /**
   * For https://kubernetes.io/docs/reference/access-authn-authz/authentication/#user-impersonation
   */
  private class KubernetesAuthImpersonation extends InterestingStringLiteral {
    KubernetesAuthImpersonation() {
      this.getStringValue() in [
          "Impersonate-User", "Impersonate-Group", "Impersonate-Uid", "Impersonate-New"
        ] or
      this.getStringValue().matches("Impersonate-Extra%")
    }
  }
}

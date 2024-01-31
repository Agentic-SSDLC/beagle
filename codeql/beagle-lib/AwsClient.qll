private import go

class AwsSdkV1NewSessionFunction extends Function {
  AwsSdkV1NewSessionFunction() {
    // New, NewSession, NewSessionWithOptions
    this.getQualifiedName().matches("github.com/aws/aws-sdk-go/aws/session.New%")
  }
}

class AwsSdkNewServiceClientFunction extends Function {
  AwsSdkNewServiceClientFunction() {
    (
      this.getPackage().getPath().matches("github.com/aws/aws-sdk-go/service/%")
      or
      this.getPackage().getPath().matches("github.com/aws/aws-sdk-go-v2/service/%")
    ) and
    this.getName().matches("New%")
    /*
     * I tried to match the parameter's type but getParameter() on the Function failed to give me back anything, so let's go through the calls :)
     * Issue is it's super slow, and not clear if this is reliable...
     *
     *     and
     *     exists(CallExpr call |
     *      call = this.getACall().asExpr() and
     *      call.getAnArgument().getType().(PointerType).getBaseType().getQualifiedName() = "github.com/aws/aws-sdk-go/aws/session.Session"
     *    )
     */

    }
}

class AwsSdkV2LoadConfig extends Function {
  AwsSdkV2LoadConfig() {
    // https://pkg.go.dev/github.com/aws/aws-sdk-go-v2/config
    this.getPackage().getPath() = "github.com/aws/aws-sdk-go-v2/config" and
    this.getName() in ["LoadDefaultConfig", "LoadSharedConfigProfile"]
  }
}

class InterestingAwsFunction extends Function {
  InterestingAwsFunction() {
    this instanceof AwsSdkV1NewSessionFunction or
    this instanceof AwsSdkNewServiceClientFunction or
    this instanceof AwsSdkV2LoadConfig
  }
}

/**
 * @name String literals that could be of interest for security
 * @kind problem
 * @problem.severity info
 * @id go/beagle-queries-indicator/interesting-string-literals
 */

import go
import beagle

from InterestingStringLiteral isl
select isl, "Potentitally security-relevant string literal found: $@", isl, isl.getStringValue()
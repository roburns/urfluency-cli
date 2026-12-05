// Package all registers every analyzer and scanner. Import it for its side
// effect wherever code is analyzed, so the CLI and the hosted ratings in
// package score use the same set.
package all

import (
	_ "github.com/roburns/urfluency-cli/pkg/analyzers/c"
	_ "github.com/roburns/urfluency-cli/pkg/analyzers/cpp"
	_ "github.com/roburns/urfluency-cli/pkg/analyzers/csharp"
	_ "github.com/roburns/urfluency-cli/pkg/analyzers/dart"
	_ "github.com/roburns/urfluency-cli/pkg/analyzers/golang"
	_ "github.com/roburns/urfluency-cli/pkg/analyzers/java"
	_ "github.com/roburns/urfluency-cli/pkg/analyzers/javascript"
	_ "github.com/roburns/urfluency-cli/pkg/analyzers/kotlin"
	_ "github.com/roburns/urfluency-cli/pkg/analyzers/php"
	_ "github.com/roburns/urfluency-cli/pkg/analyzers/powershell"
	_ "github.com/roburns/urfluency-cli/pkg/analyzers/python"
	_ "github.com/roburns/urfluency-cli/pkg/analyzers/ruby"
	_ "github.com/roburns/urfluency-cli/pkg/analyzers/rust"
	_ "github.com/roburns/urfluency-cli/pkg/analyzers/secrets"
	_ "github.com/roburns/urfluency-cli/pkg/analyzers/shell"
	_ "github.com/roburns/urfluency-cli/pkg/analyzers/swift"
)

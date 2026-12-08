## `Net.Effects` for basic-cli 0.28.1, so the examples and tests can run.
##
## This is a package of its own rather than part of ldap3: the client imports no
## platform. An app on basic-cli depends on both:
##
##   ldap3: "../package/main.roc",
##   net: "../adapters/basic-cli/main.roc",
package
	[BasicCliNet]
	{
		ldap3: "../../package/main.roc",
		pf: platform "https://github.com/roc-lang/basic-cli/releases/download/0.28.1/7brgwR8YUqfeGrkdfF1V4GPPN7DnP7ftqub9KcrTEZtr.tar.zst",
		roc: "0.1.0",
	}

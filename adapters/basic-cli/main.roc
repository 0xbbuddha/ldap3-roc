## `Net.Effects` for basic-cli 0.29.0, so the examples and tests can run.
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
		pf: platform "https://github.com/roc-lang/basic-cli/releases/download/0.29.0/9WyaGWRAjfxQYBS6Q1BkXR3F1mauDvLUzQDaQmLVAWWC.tar.zst",
		roc: "0.1.0",
	}

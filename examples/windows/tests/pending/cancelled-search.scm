;; PENDING on the spec runner serving TCP fixtures (plan T2). Today the
;; runner parses tcp-fixture but every granted endpoint still answers
;; Unavailable(160), so this spec lives outside tests/specs. When T2 lands,
;; record the fixture it names (see "Regenerate the recorded fixtures" in the
;; README), move the spec to tests/specs and the fixture to tests/fixtures,
;; and fix the paths.
;; The fixture's first connection answers the bind and the Root DSE, then
;; holds the search reply back (`wait 60000`), so Cancel always comes first.
;; Its second connection serves the reconnect.
(test "a cancelled search takes the connection with it, and the app says so"
  (setup (tcp-fixture "ldap.example.test" 636 "tests/pending/fixtures/openldap-held-search.tcp"))
  (steps
    (fill (text-field "Server") "ldap.example.test")
    (fill (text-field "User") "uid=alice,ou=people,dc=example,dc=test")
    (fill (text-field "Password") "alice-password")
    (click (button "Connect"))
    (await-work)
    (expect-visible (text "Connected to ldap.example.test:636 over LDAPS"))
    (click (button "Search"))
    (expect-disabled (button "Cancel") false)
    (click (button "Cancel"))
    (expect-visible (text "The search was cancelled"))
    (expect-visible (text "Not connected"))
    (expect-disabled (button "Search") true)
    (fill (text-field "Password") "alice-password")
    (click (button "Connect"))
    (await-work)
    (expect-visible (text "Connected to ldap.example.test:636 over LDAPS"))))

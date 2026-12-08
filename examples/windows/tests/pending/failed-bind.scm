;; PENDING on the spec runner serving TCP fixtures (plan T2). Today the
;; runner parses tcp-fixture but every granted endpoint still answers
;; Unavailable(160), so this spec lives outside tests/specs. When T2 lands,
;; record the fixture it names (see "Regenerate the recorded fixtures" in the
;; README), move the spec to tests/specs and the fixture to tests/fixtures,
;; and fix the paths.
(test "a wrong password is invalidCredentials, and the connection is gone"
  (setup (tcp-fixture "ldap.example.test" 636 "tests/pending/fixtures/openldap-failed-bind.tcp"))
  (steps
    (fill (text-field "Server") "ldap.example.test")
    (fill (text-field "User") "uid=alice,ou=people,dc=example,dc=test")
    (fill (text-field "Password") "not-alice-password")
    (click (button "Connect"))
    (await-work)
    (expect-visible (text "The user name or password is wrong"))
    (expect-visible (text "Not connected"))
    (expect-disabled (button "Search") true)))

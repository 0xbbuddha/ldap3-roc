;; PENDING on the spec runner serving TCP fixtures (plan T2). Today the
;; runner parses tcp-fixture but every granted endpoint still answers
;; Unavailable(160), so this spec lives outside tests/specs. When T2 lands,
;; record the fixture it names (see "Regenerate the recorded fixtures" in the
;; README), move the spec to tests/specs and the fixture to tests/fixtures,
;; and fix the paths.
(demo "Connect, search twice on one connection, and select an entry"
  (setup
    (tcp-fixture "ldap.example.test" 636 "tests/pending/fixtures/openldap-session.tcp")
    (window-size 1120 760))
  (steps
    (wait 600)
    (fill (text-field "Server") "ldap.example.test")
    (fill (text-field "User") "uid=alice,ou=people,dc=example,dc=test")
    (fill (text-field "Password") "alice-password")
    (wait 400)
    (click (button "Connect"))
    (await-work)
    (expect-visible (text "Connected to ldap.example.test:636 over LDAPS"))
    (wait 700)
    (fill (text-field "Filter") "(objectClass=inetOrgPerson)")
    (click (button "Search"))
    (await-work)
    (expect-visible (text "Found 2 entries"))
    (wait 500)
    (select-row (list-view "Entries") "uid=bob,ou=people,dc=example,dc=test")
    (wait 900)
    (fill (text-field "Filter") "(cn=staff)")
    (click (button "Search"))
    (await-work)
    (expect-visible (text "Found 1 entry"))
    (wait 1200)))

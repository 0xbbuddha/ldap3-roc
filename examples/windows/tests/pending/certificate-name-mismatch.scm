;; PENDING on the spec runner serving TCP fixtures (plan T2). Today the
;; runner parses tcp-fixture but every granted endpoint still answers
;; Unavailable(160), so this spec lives outside tests/specs. Its fixture is
;; written by hand and needs no recording. When T2 lands, move the spec to
;; tests/specs and the fixture to tests/fixtures, and fix the path.
(test "a certificate for another name fails the connect, and nothing is sent"
  (setup (tcp-fixture "ldap.example.test" 636 "tests/pending/fixtures/name-mismatch.tcp"))
  (steps
    (fill (text-field "Server") "ldap.example.test")
    (click (button "Connect"))
    (await-work)
    (expect-visible (text "The certificate does not name ldap.example.test"))
    (expect-visible (text "Not connected"))))

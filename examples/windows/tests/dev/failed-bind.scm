;; Replays recorded TCP, so it needs no server. It runs with the dev
;; variant, which grants the containers' loopback ports:
;;   roc $L -- test --config dev --specs tests/dev
;; Recorded against the OpenLDAP container with
;;   roc $L -- record-fixtures --config dev tests/dev/failed-bind.scm
(test "a wrong password is invalidCredentials, and the connection is gone"
  (setup (tcp-fixture "localhost" 47851 "tests/fixtures/openldap-failed-bind.tcp"))
  (steps
    (fill (text-field "Server") "localhost")
    (fill (text-field "User") "uid=alice,ou=people,dc=example,dc=test")
    (fill (text-field "Password") "not-alice-password")
    (click (button "Connect"))
    (await-work)
    (expect-visible (text "The user name or password is wrong"))
    (expect-visible (text "Not connected"))
    (expect-disabled (button "Search") true)
    (expect-disabled (button "Connect") false)))

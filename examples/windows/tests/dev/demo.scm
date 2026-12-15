;; Replays recorded TCP, so it needs no server. It runs with the dev
;; variant, which grants the containers' loopback ports:
;;   roc $L -- test --config dev --specs tests/dev
;; Recorded against the OpenLDAP container with
;;   roc $L -- record-fixtures --config dev tests/dev/demo.scm
;; and the GIF for the README with
;;   roc $L -- record --config dev tests/dev/demo.scm
(demo "Connect, search twice on one connection, and select an entry"
  (setup
    (tcp-fixture "localhost" 47851 "tests/fixtures/openldap-session.tcp")
    (window-size 1120 860))
  (steps
    (wait 600)
    (fill (text-field "Server") "localhost")
    (fill (text-field "User") "uid=alice,ou=people,dc=example,dc=test")
    (fill (text-field "Password") "alice-password")
    (wait 400)
    (click (button "Connect"))
    (await-work)
    (expect-visible (text "Connected to localhost:47851 over LDAPS"))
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

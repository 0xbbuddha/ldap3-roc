;; Replays recorded TCP, so it needs no server. It runs with the dev
;; variant, which grants the containers' loopback ports:
;;   roc $L -- test --config dev --specs tests/dev
;; Recorded against the Samba container, whose whole tree takes long enough
;; to send that Cancel comes first, with
;;   roc $L -- record-fixtures --config dev tests/dev/cancelled-search.scm
;; then edited by hand: the search reply in the first connection was cut
;; and replaced by "wait 60000", so the replay never answers the search.
(test "a cancelled search takes the connection with it, and the app says so"
  (setup (tcp-fixture "localhost" 47853 "tests/fixtures/samba-held-search.tcp"))
  (steps
    (fill (text-field "Server") "localhost:47853")
    (fill (text-field "User") "alice@example.test")
    (fill (text-field "Password") "Alice-Passw0rd!")
    (click (button "Connect"))
    (await-work)
    (expect-visible (text "Connected to localhost:47853 over LDAPS"))
    (fill (text-field "Filter") "(objectClass=*)")
    (click (button "Search"))
    (expect-disabled (button "Cancel") false)
    (click (button "Cancel"))
    (expect-visible (text "The search was cancelled"))
    (expect-visible (text "Not connected"))
    (expect-disabled (button "Search") true)
    (await-work)
    (fill (text-field "Password") "Alice-Passw0rd!")
    (click (button "Connect"))
    (await-work)
    (expect-visible (text "Connected to localhost:47853 over LDAPS"))))

(test "an endpoint outside the grant is refused before anything is sent"
  (setup (window-size 1120 860))
  (steps
    (fill (text-field "Server") "ldap.example.test:3269")
    (fill (text-field "User") "someone@example.test")
    (fill (text-field "Password") "typed-password")
    (click (button "Connect"))
    (await-work)
    (expect-visible (text "This app may not connect to ldap.example.test:3269"))
    (expect-visible (text "Not connected"))
    (expect-disabled (button "Search") true)
    (expect-disabled (button "Connect") false)))

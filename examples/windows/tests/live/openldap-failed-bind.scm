(test "a wrong password is invalidCredentials, and the app stays disconnected"
  (setup (live-effects tcp) (window-size 1120 860))
  (steps
    (fill (text-field "Password") "not-alice-password")
    (click (button "Connect"))
    (await-work)
    (expect-visible (text "The user name or password is wrong"))
    (expect-visible (text "Not connected"))
    (expect-disabled (button "Search") true)
    (expect-disabled (button "Connect") false)))

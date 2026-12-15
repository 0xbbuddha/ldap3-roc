(test "a simple bind with a UPN over StartTLS on the Samba domain controller"
  (setup (live-effects tcp) (window-size 1120 860))
  (steps
    (fill (text-field "Server") "localhost:47852")
    (select (radio-group "Transport") "starttls")
    (fill (text-field "User") "alice@example.test")
    (fill (text-field "Password") "Alice-Passw0rd!")
    (click (button "Connect"))
    (await-work)
    (expect-visible (text "Connected to localhost:47852 over StartTLS"))
    (fill (text-field "Filter") "(cn=Domain Admins)")
    (click (button "Search"))
    (await-work)
    (expect-visible (text "Found 1 entry"))))

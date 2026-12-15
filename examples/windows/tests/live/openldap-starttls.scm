(test "StartTLS on the OpenLDAP container's plain port, then a search"
  (setup (live-effects tcp) (window-size 1120 860))
  (steps
    (select (radio-group "Transport") "starttls")
    (click (button "Connect"))
    (await-work)
    (expect-visible (text "Connected to localhost:47850 over StartTLS"))
    (fill (text-field "Filter") "(uid=alice)")
    (click (button "Search"))
    (await-work)
    (expect-visible (text "Found 1 entry"))
    (expect-list-rows (list-view "Entries") "uid=alice,ou=people,dc=example,dc=test")))

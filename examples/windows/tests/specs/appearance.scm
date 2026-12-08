(test "the empty window in light and dark"
  (setup (window-size 1120 760))
  (steps
    (select (combo-box "Appearance") "light")
    (await-work)
    (screenshot "empty-light")
    (select (combo-box "Appearance") "dark")
    (await-work)
    (screenshot "empty-dark")
    (expect-selection (combo-box "Appearance") "dark")))

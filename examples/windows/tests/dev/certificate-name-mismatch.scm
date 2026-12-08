;; Replays recorded TCP, so it needs no server. It runs with the dev
;; variant, which grants the containers' loopback ports:
;;   roc $L -- test --config dev --specs tests/dev
;; Its fixture is written by hand: the handshake fails, so nothing is sent.
(test "a certificate for another name fails the connect, and nothing is sent"
  (setup (tcp-fixture "localhost" 47851 "tests/fixtures/name-mismatch.tcp"))
  (steps
    (fill (text-field "Server") "localhost")
    (click (button "Connect"))
    (await-work)
    (expect-visible (text "The certificate does not name localhost"))
    (expect-visible (text "Not connected"))
    (expect-disabled (button "Search") true)))

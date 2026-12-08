;; Replays recorded TCP, so it needs no server. It runs with the dev
;; variant, which grants the containers' loopback ports:
;;   roc $L -- test --config dev --specs tests/dev
;; NTLM mixes the job's random bytes and clock into its messages, so the
;; recording also wrote the jobs' draws; replayed, the bind's messages
;; match the transcript byte for byte. Recorded against the Samba container:
;;   roc $L -- record-fixtures --config dev tests/dev/samba-ntlm.scm
(test "NTLM over LDAPS on the Samba domain controller replays byte for byte"
  (setup
    (tcp-fixture "localhost" 47853 "tests/fixtures/samba-ntlm.tcp")
    (job-inputs "tests/fixtures/samba-ntlm.inputs"))
  (steps
    (fill (text-field "Server") "localhost:47853")
    (select (radio-group "Sign in") "ntlm")
    (fill (text-field "User") "EXAMPLE\\alice")
    (fill (text-field "Password") "Alice-Passw0rd!")
    (click (button "Connect"))
    (await-work)
    (expect-visible (text "Connected to localhost:47853 over LDAPS"))
    (expect-visible (text "Signed in as EXAMPLE\\alice."))
    (fill (text-field "Base DN") "")
    (fill (text-field "Filter") "(sAMAccountName=alice)")
    (click (button "Search"))
    (await-work)
    (expect-visible (text "Found 1 entry"))))

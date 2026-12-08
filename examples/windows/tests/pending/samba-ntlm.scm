;; PENDING on the spec runner serving TCP fixtures (plan T2). Today the
;; runner parses tcp-fixture but every granted endpoint still answers
;; Unavailable(160), so this spec lives outside tests/specs. When T2 lands,
;; record the fixture it names (see "Regenerate the recorded fixtures" in the
;; README), move the spec to tests/specs and the fixture to tests/fixtures,
;; and fix the paths.
;; NTLM mixes the job's random bytes and clock into its messages, so the
;; recording also writes a job-inputs fixture that pins them for job 1.
(test "NTLM over LDAPS on the Samba domain controller replays byte for byte"
  (setup
    (tcp-fixture "dc1.example.test" 636 "tests/pending/fixtures/samba-ntlm.tcp")
    (job-inputs "tests/pending/fixtures/samba-ntlm.inputs"))
  (steps
    (fill (text-field "Server") "dc1.example.test")
    (select (radio-group "Sign in") "ntlm")
    (fill (text-field "User") "EXAMPLE\\alice")
    (fill (text-field "Password") "Alice-Passw0rd!")
    (click (button "Connect"))
    (await-work)
    (expect-visible (text "Connected to dc1.example.test:636 over LDAPS"))
    (fill (text-field "Filter") "(sAMAccountName=alice)")
    (click (button "Search"))
    (await-work)
    (expect-visible (text "Found 1 entry"))))

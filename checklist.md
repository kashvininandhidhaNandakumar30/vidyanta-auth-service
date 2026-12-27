# Task 2 checklist: secure authentication lab

## Set up

- [ ] Node.js 20+ installed; `npm install` and `npm start` work
- [ ] Saved the starter output: `npm test > test-output-before.txt` (5 passed, 22 failed, 5 todo)
- [ ] Read the four guides in `guides/`

## Passwords and validation (S01-S05)

- [ ] Slow salted hash with constant-time comparison
- [ ] Email and password rules on the server
- [ ] Non-text login fields refused with 400

## Errors and rate limits (S06-S09)

- [ ] One generic login failure message
- [ ] Account lock after 5 failures with Retry-After
- [ ] Unknown emails limited the same way
- [ ] IP limit after 20 failures

## Sessions (S10-S17)

- [ ] Cookie flags HttpOnly, Secure, SameSite, Path
- [ ] Random 32+ character IDs, rotated at login
- [ ] POST-only logout that deletes the session
- [ ] 30-minute idle and 8-hour absolute timeouts
- [ ] /api/me sends only safe fields with Cache-Control: no-store

## Requests, errors and logs (S18-S22)

- [ ] JSON only on login and register; 10 KB body limit
- [ ] Short error answers with no stack traces
- [ ] No passwords in logs; success, failure and blocked events logged

## Submit

- [ ] All 26 tests pass: `npm test > test-output.txt`
- [ ] SECURITY-NOTE.md written from the template
- [ ] Repository is private-safe: no real data, no secrets, .gitignore in place
- [ ] Optional: own tests in test/my-tests.test.js; GitHub Actions run is green
- [ ] One public or view-only link to the repository

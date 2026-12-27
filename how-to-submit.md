# How to submit Task 2

1. Put the lab in its own GitHub repository with `auth-lab` as the root (so `package.json` is at the top).
2. Commit in small steps with clear messages ("S07: lock account after 5 failures"). The history is part of your evidence.
3. Add these files:
   - `test-output-before.txt`: the starter run (5 passed, 22 failed, 5 todo);
   - `test-output.txt`: your final run;
   - `SECURITY-NOTE.md`: from `templates/auth-security-note.md`.
4. Check the repository is private-safe: no `.env`, no real names, emails or passwords, no `node_modules`.
5. Optional: the GitHub Actions run is green; your own tests in `test/my-tests.test.js`.
6. Submit one public or view-only link to the repository.

Never edit `test/security.test.js` or `test/baseline.test.js` to make them pass: the reviewer compares them with the
pack's copies.

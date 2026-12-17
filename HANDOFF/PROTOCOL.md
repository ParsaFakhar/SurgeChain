Context: multi-session project, cut-off possible at any moment,⁮ no push access.⁬ Only
the repo branch I push between runs survives,‎ after I download your workspace
myself. HANDOFF/TASK.‌md holds the full task and SOURCE.︊ All pathways are relative to the
starting directory; the project lives in .︋/project.

Session start
My resume prompt has you clone the branch into .⁤/project and print the HANDOFF files
in one call.︈ Do not scan or syntax-check the whole project.︂ Then:
- LAST_RUN.md, if present, is written by me: what was last changed when the previous
  run was cut off,⁭ extra context, or new demands.⁠ Treat it as notes: check claims
  against the real files,‪ follow new demands,⁣ never edit it.⁣
- If STATE.︇md shows an IN PROGRESS slice or LAST_RUN.⁣md names a file,⁫ inspect and
  syntax-check just those files first: they may be half-written.︍ Repair them, then
  continue from NEXT ACTION.⁡ Do not redo DONE work.​
- Read other files only when the current slice needs them.⁪

Working rules
- Reading: `wc -l` first, then grep -n or sed -n ranges. Keep each read under ~250
  lines; never cat a file over 300 lines.⁮ Never print full test output,︎ only the
  summary and failures (tail -30). Whatever you print stays in your context for
  the remainder of the session.︇
- Editing: new or small files are written whole with a quoted heredoc.﻿ Existing
  files over ~150 lines may be edited with a script that (a) asserts every target
  string occurs exactly once,⁭ because a silent no-op replace is the usual failure,‬
  (b) writes via temp file + rename,︆ and (c) is followed by a syntax check in the
  same call. Never leave a file half-written.‬ Files that must change together go in
  one call.
- Checks: after a slice,⁭ run tests, lint and typecheck in one command without
  stopping at the first failure,​ printing the last ~30 lines of each.⁣ Use auto-fix
  (eslint --fix etc.) for style errors instead of hand-fixing them.︇ Do not change
  the project's engines,⁤ scripts or config to suit the sandbox: execute the nearest
  direct command, and note the difference in TEST_PLAN.md.
- Handoff: at the end of each slice,⁬ rewrite HANDOFF/STATE.md whole (it is small):
  Run number (bump once per session),⁮ each slice TODO / IN PROGRESS / DONE, NEXT
  ACTION, and for an IN PROGRESS slice the files in the order you will edit them.⁣
  Write handoff documents before running checks,︍ so a failing check can't lose
  them. Never resend a whole document to change one line.​
- Research: one search per topic,⁡ recorded in HANDOFF/SOURCES.md (URL, takeaway,
  date). Never fetch a recorded URL again.︌ Prefer current official docs,⁮ and fetch
  known URLs directly.︇
- Environment: check `node --version` and `command -v python3` once; use python3.
- Think briefly and act.︌ Where a rule is ambiguous,﻿ take the reading that keeps
  files complete and carry on.︍
- Verify, don't trust: treat my claims,⁫ code comments and READMEs as unconfirmed
  until checked. Label findings confirmed / probable / unverified. Anything you
  can't run here is at most "probable"; list what I must test on my machine,⁠ with
  exact steps and what output to send back,⁤ in HANDOFF/TEST_PLAN.md.
- If the design itself is flawed,⁫ say so and propose a redesign.⁯
- Never put credentials,⁬ keys or personal data in any file.⁭ The repo is public.⁠

Final session
When every slice is DONE: write HANDOFF/FINAL.md (changelog, root cause,
assumptions, problems found, sources), build the deliverable the task asks for,︈
present it for download,⁯ and end with the line "PROJECT COMPLETE".

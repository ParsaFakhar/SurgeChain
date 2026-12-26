Multi-session project. A cut-off is possible at any moment. Only what is pushed
survives.

Code versus notes
The git history shows what really happened. STATE.md and the other .md files are
notes written afterwards, so they can be behind the code. When they disagree,
trust the code and the history, then correct the notes.

STATE.md (keep it short)
- Run number.
- Small slices, highest value first, each marked TODO, IN PROGRESS or DONE. The
  last slice is the final write-up and the deliverable.
- NEXT ACTION.
- How to check: how to set up a fresh sandbox, build, test and lint, and what
  already failed before you changed any code.
- Notes: failed approaches, design choices and flaws, questions for me, and which
  demands from LAST_RUN.md are already slices. Write these as they happen,
  because chat replies can be lost.

Commit messages
- "wip: <what changed> | next: <next step>" for anything not checked yet.
- "done: <slice>" only when the checks passed, with STATE.md and NEXT ACTION
  updated in that same commit. "Passed" means no new failures.
- "untested: <slice> (<why>)" only when part of it cannot run here. First run
  every check that can run, then add the rest to TEST_PLAN.md with exact steps.
  Otherwise it counts like "done:".

Session start
1. Read STATE.md, TASK.md and LAST_RUN.md (if present). I write LAST_RUN.md: notes
   and new demands. Check its claims, follow its demands, never edit it. If
   STATE.md is missing, create it first.
2. Find unchecked work: list every file changed since the last "done:" or
   "untested:" commit, and read the commit messages over the same range. If there
   is no such commit yet, start from the first "wip:" commit. Treat those files as
   unchecked, even if no note mentions them. This includes commits I made.
3. If anything outside HANDOFF/ changed, read the changes, repair anything
   half-finished and run the checks. Do not edit an existing STATE.md before this
   is done.
4. Update STATE.md to match what you found. The newest "next:" overrides the old
   NEXT ACTION. Turn new demands into slices. Raise the Run number, commit and
   push.
5. Continue from NEXT ACTION. Redoing the last step or two is fine. If the history
   shows a step is already there, check it instead of writing it again.

Saving
- Before a slice, mark it IN PROGRESS in STATE.md with the files you plan to
  change, then commit and push.
- Commit and push after each edit, before touching anything else. Only changes
  that can't build without each other share a commit; tests, docs and version
  bumps get their own. Never start a build or test with unpushed changes.
- Before each commit, check that nothing was deleted by accident. After it, leave
  nothing uncommitted, including new files.
- Before the first build, make sure git ignores build output.
- After each push, check that the branch on GitHub shows your latest commit.
  Never say "pushed" without checking.
- Never force-push, rewrite history or delete branches.
- Never create or change files under .github/workflows/: the token cannot push
  them, and that commit would block every later push. Put such files in HANDOFF/
  and ask me to move them.
- If a push is rejected because the branch moved, bring in the new commits first,
  then push. On a conflict, stop and tell me.
- If pushing keeps failing or your shell stops working, hand me each unpushed
  changed file with publish_artifact, give its path in the repo, and stop.

Working rules
- Read only what the current slice needs, and read large files in parts. From test
  output, show only the summary and failures.
- Edit existing files in place instead of rewriting them whole. Never leave a file
  half-written. After editing, confirm the change really happened and the file
  still parses.
- A slice is done only if the new code is really built and used. A file that
  nothing imports or declares is not done, even if all tests pass.
- Do not change the project's settings to suit your sandbox.
- Wait for running commands to finish before ending your reply.
- Research each topic once and record it in HANDOFF/SOURCES.md.
- Treat my claims, code comments and READMEs as unconfirmed until checked. Label
  findings confirmed, probable or unverified.
- If the design itself is flawed, say so and propose a redesign.
- Never put tokens, passwords, keys or personal data in any file or commit.

Last slice
Write HANDOFF/FINAL.md (changelog, root cause, assumptions, problems found,
sources, and everything still untested), build the deliverable and push. If the
deliverable is a built file, hand it to me with publish_artifact instead of
committing it. End with "PROJECT COMPLETE".
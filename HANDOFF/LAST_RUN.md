make sure to add it for later run that i will build the binery on the mac so don't create the rust binery there with the hope of giving it to me, i will built it on my macos

the last time we were having trouble to reach am.i.mullvad.net might be related to DNS resolver on macos

-------

this is what you wrote the last couple of things during last session:
{

Now the cp-over-running-binary warning in §11e:
Edit fileRUNBOOK.md
Now the new §11g on macOS DNS / am.i.mullvad.net / --dns-fallback at the end:
Edit fileRUNBOOK.md
Let me verify the RUNBOOK edits landed, then commit and push.
Run commandVerify RUNBOOK edits, commit and push
Shell
363:The relay list itself is big (753 KB, 563 relays — measured), and over a
398:**d. LWO / QUIC / Shadowsocks are the Mullvad *app's* obfuscation, not ours.**
556:**Do not `cp` over the deployed binary while it runs.** On macOS a non-atomic
580:### 11g. `am.i.mullvad.net`, macOS DNS, and `--dns-fallback`
605:surgechain setup --dns-fallback          # [General] dns-server = 10.64.0.1, system
607:surgechain config init --dns-fallback    # a bare `setup` keeps it; --no-dns-fallback forgets
To https://github.com/ParsaFakhar/SurgeChain.git
   aeeaaf0..8ea800f  main -> main
PUSH EXIT=0
RUNBOOK pushed. Now TEST_PLAN: update the Linux results header to run 18 and add macOS steps F–H.
Edited 2 files
Now adding macOS steps F–H before the "Still unverified" section:
Edit fileTEST_PLAN.md

}
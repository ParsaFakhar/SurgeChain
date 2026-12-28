the last time we were having trouble to reach api.mullvad.net, it might be related to DNS resolver on macos,
specifically [!   api.mullvad.net is unreachable directly: request to https://api.mullvad.net/app/v1/relays failed: error sending request for url (https://api.mullvad.net/app/v1/relays): client error (Connect): tcp connect error: Operation timed out (os error 60)
  retrying the API through NodeMaven (it sees the hostname,
  not the TLS contents)
]

my country/ISP/Network is hostile to VPN use, it might be a good idea to add some log debug into this project so maybe we can pin point what went wrong, this is a weird thing as in one session in the past this used to work, i remember we could sucessfully log in at least, now it's not even that happening

one important thing is that right now no device/slot out of 5 is registered, there is no "better diver", if the code think it is, then it is wrong and the process for checking whether we are using a device or not is faulty, needs fixing as well

the credentials are fake, so don't worry, it is automatically replaced with mock data during push.

-----------

this is your last thing you were thinking before getting cut off:

[
The baseline task finished. Re-running the checks with captured output (build is cached now) to record the exact baseline.⁯
Now implementing. First, the PATH-scanning helpers in install.rs.‍
Now the install.︉rs unit tests for the PATH scanner.
Now the install integration tests.︊
Code changes complete.︃ Building and running the affected tests first.⁢
Both pass. Now the full suite,︄ clippy, and fmt.
Let me run the checks writing to a log file I can poll.
Now the deep_probe output in commands/mod.rs: the hijack explanation and the PoisonedDns arm.︍


]
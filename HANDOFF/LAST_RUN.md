the project is finished, but i need you to check a couple of things for me:

DNS Leaks + WebTRC leaks

i need these leaks to give UK location results in my project:

DO NOT suggest to turn off my webtrc or anything like that, that would alarm fingerprinters of a harden browser which is what we are trying to avoid happening, we need to route the traffic through the residential proxy

the point is when i go to websites for webtrc leaks, it should no say Norway or the country i actually am, it needs to give UK (or the residential exit ip country i pick)

right now the project is inconsistent, one time it leaks my real ip, other time it gave USA! other time it gave a different UK ip,...

also in websites like : https://ips.al/tls

the TLS fingerprint says "linux/andriod", do a research to see whether it is possible to change anything in the tls to make it Macos, as that's the device we are working with (although that might be difficult i imagine since the final exit ip is gonna be from NodeMaven, whether we can make sure the TLS remains unchaine regarding this fingerprint tactic, is not clear to, this needs research)


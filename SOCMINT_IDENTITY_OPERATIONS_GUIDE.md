# SOCMINT / Identity Fusion Operations Guide

## In-framework tools currently available for SOCMINT / person investigations

- sherlock
- maigret
- holehe
- theHarvester
- spiderfoot
- PhoneInfoga

## Additional 40 tools merged into the identity-fusion methodology

1. socialscan
2. ghunt
3. twint
4. instaloader
5. toutatis
6. sn0int
7. osrframework
8. h8mail
9. dehashed-cli
10. blackbird
11. whatsmyname
12. nexfil
13. social-analyzer
14. seekr
15. namechk
16. checkusernames
17. snoop
18. username-anarchy
19. profil3r
20. recon-ng
21. metagoofil
22. creepy
23. gitfive
24. dnstwist
25. intelx
26. haveibeenpwned-cli
27. emailrep
28. hunterio-cli
29. skymem
30. linkedin2username
31. sherlockeye
32. maigret-web
33. socid-extractor
34. waybackpack
35. octosuite
36. googlesearch-cli
37. clearbit-cli
38. fullcontact-cli
39. pipl-cli
40. breachdirectory

## 9-stage flagship pipeline (B→K)

- **Stage B — Username sweep**
  - sherlock, maigret, nexfil, blackbird, socialscan, whatsmyname, social-analyzer, checkusernames, namechk, snoop, username-anarchy, osrframework, seekr, profil3r
- **Stage C — Email pivot & breach**
  - holehe, h8mail, emailrep, emailfinder, ignorant, breach-parse, dehashed-cli
- **Stage D — Social media deep dive**
  - instaloader, toutatis, twint, tinfoleak, socid-extractor
- **Stage E — Domain intel**
  - theHarvester, spiderfoot, metagoofil, dnstwist, linkedin2username, crosslinked
- **Stage F — Code/secrets**
  - gitfive, octosuite, trufflehog, gitleaks, gitrecon
- **Stage G — Phone OSINT**
  - phoneinfoga
- **Stage H — Dark web/breach**
  - pwndb-cli, intelx
- **Stage I — Geolocation/metadata**
  - creepy, waybackpack, ghunt, sn0int, recon-ng, buster, osintgram
- **Stage J — Correlation/confidence/dedup**
  - confidence scoring + graph-edge correlations
- **Stage K — Multi-format report**
  - JSON / CSV / XLSX / PDF / HTML with fallback chain

## Investigation methodology

1. Seed with username/email/name/domain/phone.
2. Sweep username across identity services.
3. Pivot discovered usernames to emails and platform accounts.
4. Pivot emails into breach/account intelligence.
5. Pivot to domain/name intelligence and metadata trails.
6. Correlate entities into confidence graph.
7. Remove duplicates and retain normalized entities.
8. Emit everything in selectable report format.

## Reliability behavior

- Missing tools are not fatal.
- Failed tools are logged and pipeline proceeds to next tool.
- Reports always export with fallback (JSON if advanced formats unavailable).

## Example usage

```bash
python rtf.py module run osint/identity_fusion \
  --options '{"username":"target_handle","email":"target@example.com","full_name":"Target Name","domain":"example.com","phone":"+15555550123","output_format":"html"}'
```

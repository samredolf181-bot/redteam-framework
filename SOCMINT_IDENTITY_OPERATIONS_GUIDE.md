# SOCMINT / Identity Fusion Operations Guide

## In-framework SOCMINT/identity tools (current baseline)

- sherlock
- maigret
- holehe
- theHarvester
- spiderfoot
- PhoneInfoga
- trufflehog
- gitleaks

## Flagship identity fusion pipeline (9 stages: B→K)

### Stage B — Username sweep (14)
sherlock, maigret, nexfil, blackbird, socialscan, whatsmyname, social-analyzer, checkusernames, namechk, snoop, username-anarchy, osrframework, seekr, profil3r

### Stage C — Email pivot & breach (7)
holehe, h8mail, emailrep, emailfinder, ignorant, breach-parse, dehashed-cli

### Stage D — Social media deep dive (5)
instaloader, toutatis, twint, tinfoleak, socid-extractor

### Stage E — Domain intel (6)
theHarvester, spiderfoot, metagoofil, dnstwist, linkedin2username, crosslinked

### Stage F — Code/secrets (5)
gitfive, octosuite, trufflehog, gitleaks, gitrecon

### Stage G — Phone OSINT (1)
phoneinfoga

### Stage H — Dark web/breach (2)
pwndb-cli, intelx

### Stage I — Geolocation/metadata (8)
creepy, waybackpack, ghunt, sn0int, recon-ng, buster, osintgram, linkylady

### Stage J — Correlation / confidence / deduplication
- Cross-entity correlation between usernames, emails, names, domains, URLs, phones
- Confidence scoring based on pivot consistency
- Deterministic dedupe and normalization

### Stage K — Multi-format reporting
- JSON
- CSV
- XLSX (with optional dependency)
- PDF (with optional dependency)
- HTML
- Automatic fallback to JSON when optional format dependencies are unavailable

> Total stage tools B..I = **48 operational command integrations**, plus Stage J/K analytics/reporting layers.

## Additional 40 supporting SOCMINT/person-investigation tools

1. knowem
2. peekyou-scraper
3. usersearch-org-scraper
4. foca
5. social-searcher-cli
6. tineye-cli
7. netlytic
8. mentionmapp
9. censys
10. shodan
11. photon
12. linkylady
13. phantombuster-cli
14. shlink
15. exiftool
16. cybelangel-cli
17. kingx-redteam-framework
18. maltego
19. socialscan
20. nexfil
21. whatsmyname
22. blackbird
23. snoop
24. profil3r
25. osrframework
26. seekr
27. intelx
28. ghunt
29. h8mail
30. emailrep
31. dehashed-cli
32. twint
33. osintgram
34. recon-ng
35. spiderfoot
36. namechk
37. theHarvester
38. social-analyzer
39. sherlock
40. maigret

## Investigation methodology (automated chain)

1. Start from one or more seeds: username/email/name/domain/phone.
2. Perform broad username sweep to collect account URLs and alias handles.
3. Pivot to email intelligence and breach sources.
4. Expand into social-media deep extraction.
5. Enrich with domain/person infrastructure metadata.
6. Correlate with code/secret signals from public repositories.
7. Include phone and breach-intel pivots when available.
8. Add metadata/geolocation/temporal traces.
9. Correlate, score, dedupe, and export complete evidence in selected format.

## Module usage examples

```bash
python rtf.py module run osint/identity_fusion \
  --options '{"username":"target_handle","output_format":"json"}'

python rtf.py module run osint/identity_fusion \
  --options '{"username":"target_handle","email":"target@example.com","domain":"example.com","output_format":"html"}'

python rtf.py module run osint/identity_fusion \
  --options '{"username":"target_handle","phone":"+12025550123","output_format":"pdf","output_file":"data/target_report.pdf"}'
```

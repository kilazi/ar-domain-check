# ar-domain-check
Tells you if a .ar domain is really free to register: it says AVAILABLE only when the registry's whois and its web checker both agree.

![ar-domain-check output for four made-up domains](docs/run.png)

Output from the smoke test's fake registry, made-up domains.

```
pipx install git+https://github.com/kilazi/ar-domain-check
```

## Use
`ar-domain-check mitienda.com.ar otraidea.ar` or `ar-domain-check -f list.txt > result.tsv`. One TSV line per domain: `domain  state  detail`, state = AVAILABLE, REGISTERED (with expiry), RESTRICTED, UNKNOWN or INVALID.
All .ar zones (.ar, .com.ar, .net.ar, .org.ar, .tur.ar...). No key, no config, Python 3.8+ standard library only. Exit code 3 if any line is UNKNOWN or INVALID.

## Why not plain whois or RDAP?
whois and RDAP only know registered vs not registered. A name the registry rules forbid looks free there, and you find out at checkout.
The registry whois also rate-limits by sending nothing back; a script that reads silence as "free" lists taken names.
ar-domain-check retries silence and never concludes from it, asks the registry's own checker to split AVAILABLE from RESTRICTED, and answers UNKNOWN when the two sources do not agree.

Apache-2.0. Reusing it? Keep the NOTICE: credit kilazi/ar-domain-check.

More: https://kilazi.com/wiki/ar-domain-check/ · by kilazi

<img width="162" height="162" alt="image" src="https://github.com/user-attachments/assets/d39711e6-6570-4efd-931a-a0123dbb9883" />
https://www.abuseipdb.com/

# AbuseIPDB checker

Python 3 client for the [AbuseIPDB API v2 check endpoint](https://docs.abuseipdb.com/). It looks up one public IP, or a text file with one IP per line.

This repository is a fork of [pbssubhash/AbuseIPDBChecker](https://github.com/pbssubhash/AbuseIPDBChecker). It stays MIT. Copyright 2019 Subhash Popuri, and copyright 2026 Christopher Urias for this version. See [LICENSE](LICENSE).

The API key is not stored in the script. Set it in the environment:

```powershell
$env:ABUSEIPDB_API_KEY = "your-key"
```

Create a key at https://www.abuseipdb.com/account/api after you confirm the account email.

## Run

```powershell
python AbuseIPDBChecker.py --ip 1.1.1.1
python AbuseIPDBChecker.py --format csv --file example_ip.txt
python AbuseIPDBChecker.py --format json --ip 8.8.8.8 --days 90 --verbose
```

`--format` is `readable` (default), `csv`, or `json`. `--days` is `maxAgeInDays` from 1 to 365. `--verbose` includes recent reports. `--delay` waits between checks and defaults to 1 second.

Private, loopback, and reserved addresses are skipped and are not sent to the API. CSV fields that contain commas are quoted. A rate-limit response stops the run instead of hiding the error.

JSON output is one object per line. The original CSV columns stay first. Country, usage type, domain, Tor, and distinct reporters are added after them.

No third-party packages are required. Python 3.10 or newer is enough.

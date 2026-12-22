"""How the CVE database is read: `versions` (how each vendor's versions compare) and `lookup` (what the database says about one product and
version). Both files are unchanged copies from github.com/WetlBocker/toner-cve-data (toner_cve/, commit 5ccb55a), which builds the database.
The version keys in the database were made with that same versions.py, so change it there first and copy it here; never edit it here.
core/cvedb.py fetches the database and uses these."""

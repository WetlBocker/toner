-- Toner's CVE database, format 1. docs/format.md explains how to read it.
-- Published columns hold values exactly as the source wrote them. Columns Toner works out are marked "derived".

PRAGMA application_id = 0x544E4356;   -- "TNCV"
PRAGMA user_version = 1;              -- raised only when an older reader would misread the file

CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT, WITHOUT ROWID;

-- Where the data came from, how fresh it is, and the notice each source asks us to show.
CREATE TABLE sources (
    name        TEXT PRIMARY KEY CHECK (name IN ('nvd', 'cve', 'kev')),
    read_at     TEXT NOT NULL CHECK (read_at GLOB '????-??-??T??:??:??Z'),   -- last successful read, not the build time
    records     INTEGER NOT NULL CHECK (records >= 0),
    carried     INTEGER NOT NULL DEFAULT 0 CHECK (carried IN (0, 1)),        -- 1: today's read failed, this is older data
    notice      TEXT NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE products (
    id             INTEGER PRIMARY KEY,
    name           TEXT NOT NULL UNIQUE CHECK (name GLOB '?*:?*'),           -- NVD's vendor:product, such as cisco:ios_xe
    label          TEXT NOT NULL,
    scheme         TEXT NOT NULL CHECK (scheme IN ('ios', 'iosxe', 'nxos', 'asa', 'junos', 'panos', 'eos', 'numeric', 'hpe', 'esxi', 'vcenter', 'unifi')),
    no_match_means TEXT NOT NULL CHECK (no_match_means IN ('clean', 'unconfirmed'))
) STRICT;

-- Every CVE id. title and summary are kept only for CVEs in cve_products.
CREATE TABLE cves (
    id           INTEGER PRIMARY KEY,
    cve          TEXT NOT NULL UNIQUE CHECK (cve GLOB 'CVE-[0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9]*'),
    nvd_status   TEXT CHECK (nvd_status IN ('Received', 'Awaiting Analysis', 'Undergoing Analysis', 'Analyzed', 'Modified',
                                            'Deferred', 'Rejected')),        -- NULL: in the CVE list but not in NVD yet
    nvd_analysed INTEGER NOT NULL CHECK (nvd_analysed IN (0, 1)),            -- derived: NVD lists affected products
    published    TEXT CHECK (published GLOB '????-??-??'),
    modified     TEXT CHECK (modified GLOB '????-??-??'),
    cvss         REAL CHECK (cvss BETWEEN 0 AND 10),
    cvss_vector  TEXT,
    cvss_source  TEXT,                                                       -- who scored it, such as nvd@nist.gov
    kev_added    TEXT CHECK (kev_added GLOB '????-??-??'),                   -- on CISA's exploited list since; NULL: not listed
    title        TEXT,
    summary      TEXT,
    CHECK ((cvss IS NULL) = (cvss_vector IS NULL) AND (cvss IS NULL) = (cvss_source IS NULL))
) STRICT;

-- Which CVEs concern which product, and how much of each source's version data could be read (both derived).
--   full: all of it      partial: some statements are left out      none: the source names the product without usable versions
--   absent: the source does not name the product
CREATE TABLE cve_products (
    cve_id     INTEGER NOT NULL REFERENCES cves (id) ON DELETE CASCADE,
    product_id INTEGER NOT NULL REFERENCES products (id) ON DELETE RESTRICT,
    nvd_data    TEXT NOT NULL CHECK (nvd_data IN ('full', 'partial', 'none', 'absent')),
    vendor_data TEXT NOT NULL CHECK (vendor_data IN ('full', 'partial', 'none', 'absent')),
    CHECK (nvd_data <> 'absent' OR vendor_data <> 'absent'),
    PRIMARY KEY (product_id, cve_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX cve_products_cve ON cve_products (cve_id);

-- Each version string once per scheme.
CREATE TABLE versions (
    id       INTEGER PRIMARY KEY,
    scheme   TEXT NOT NULL,
    raw      TEXT NOT NULL,                                                  -- as published
    sort_key TEXT NOT NULL,                                                  -- derived: compares as plain text
    branch   TEXT NOT NULL,                                                  -- derived: release train, such as 17.9 or 15.2E
    UNIQUE (scheme, raw)
) STRICT;
CREATE INDEX versions_key ON versions (scheme, sort_key);

-- The hardware or setup a statement is limited to, as the source lists it.
CREATE TABLE conditions (
    id   INTEGER PRIMARY KEY,
    text TEXT NOT NULL UNIQUE
) STRICT;

-- One statement about versions by one source.
--   exact: exact_id only      range: start_id and/or end_id      branch: every release of one train      all: every version
-- precise = 0: the source does not settle it for this version, for example NVD naming a product with no version at all.
CREATE TABLE affected (
    id           INTEGER PRIMARY KEY,
    cve_id       INTEGER NOT NULL,
    product_id   INTEGER NOT NULL,
    source       TEXT NOT NULL CHECK (source IN ('nvd', 'vendor')),          -- NVD's analysis, or the vendor's CVE record
    status       TEXT NOT NULL CHECK (status IN ('affected', 'unaffected')),
    kind         TEXT NOT NULL CHECK (kind IN ('exact', 'range', 'branch', 'all')),
    precise      INTEGER NOT NULL CHECK (precise IN (0, 1)),                 -- derived
    exact_id     INTEGER REFERENCES versions (id) ON DELETE RESTRICT,
    start_id     INTEGER REFERENCES versions (id) ON DELETE RESTRICT,
    start_incl   INTEGER CHECK (start_incl IN (0, 1)),
    end_id       INTEGER REFERENCES versions (id) ON DELETE RESTRICT,
    end_incl     INTEGER CHECK (end_incl IN (0, 1)),
    branch       TEXT,                                                       -- derived, as versions.branch
    condition_id INTEGER REFERENCES conditions (id) ON DELETE RESTRICT,
    FOREIGN KEY (product_id, cve_id) REFERENCES cve_products (product_id, cve_id) ON DELETE CASCADE,
    CHECK ((start_id IS NULL) = (start_incl IS NULL)),
    CHECK ((end_id IS NULL) = (end_incl IS NULL)),
    CHECK ((kind = 'branch') = (branch IS NOT NULL)),
    CHECK (CASE kind WHEN 'exact' THEN exact_id IS NOT NULL AND start_id IS NULL AND end_id IS NULL
                     WHEN 'range' THEN exact_id IS NULL AND (start_id IS NOT NULL OR end_id IS NOT NULL)
                     ELSE exact_id IS NULL AND start_id IS NULL AND end_id IS NULL END)
) STRICT;
CREATE INDEX affected_exact ON affected (exact_id, product_id) WHERE exact_id IS NOT NULL;
CREATE INDEX affected_other ON affected (product_id) WHERE exact_id IS NULL;
CREATE INDEX affected_cve ON affected (product_id, cve_id);

-- Releases a source names as fixed. No row means no source states a fix, not that none exists.
CREATE TABLE fixed (
    cve_id     INTEGER NOT NULL,
    product_id INTEGER NOT NULL,
    version_id INTEGER NOT NULL REFERENCES versions (id) ON DELETE RESTRICT,
    source     TEXT NOT NULL CHECK (source IN ('nvd', 'vendor')),
    basis      TEXT NOT NULL CHECK (basis IN ('range_end', 'status_change', 'solution_text')),
    PRIMARY KEY (product_id, cve_id, version_id, source, basis),
    FOREIGN KEY (product_id, cve_id) REFERENCES cve_products (product_id, cve_id) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

-- Vendor advisories, taken from the links in the CVE records.
CREATE TABLE advisories (
    id     INTEGER PRIMARY KEY,
    vendor TEXT NOT NULL,
    ref    TEXT NOT NULL,                                                    -- such as cisco-sa-webui-xss-vwydgjou
    url    TEXT NOT NULL CHECK (url GLOB 'https://*'),
    UNIQUE (vendor, ref)
) STRICT;

CREATE TABLE advisory_cves (
    advisory_id INTEGER NOT NULL REFERENCES advisories (id) ON DELETE CASCADE,
    cve_id      INTEGER NOT NULL REFERENCES cves (id) ON DELETE CASCADE,
    PRIMARY KEY (cve_id, advisory_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX advisory_cves_advisory ON advisory_cves (advisory_id);

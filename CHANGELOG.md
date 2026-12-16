# Changelog

All notable changes to the BreachSpider Python SDK. This project follows [Semantic Versioning](https://semver.org/);
while the major version is 0, a minor release may include behavior changes, and they are listed first.

## 0.6.0 (2026-12-16)

### Added
- `client.sbom` for the new SBOM endpoints: `correlate()` (`POST /api/v1/assets/correlate-sbom`), `to_assets()`
  (`POST /api/v1/assets/sbom-to-assets`, no device checks), and `iter_correlate()` / `correlate_all()` for SBOMs over
  your plan's per-request limit (reads the SBOM once, then checks the unique components in groups). Accepts a dict,
  a file path, JSON text or bytes; XML and SPDX tag-value documents are refused client-side with a clear message.
- Models `SbomCorrelateResponse` (adds `sbom` and `skipped`) and `SbomConversion`; `CorrelateResult.sbom_components`.
- Warning code `FIX_PLAN_NOT_COMPUTED`: for products with a very long vulnerability history (the Linux kernel) the
  API returns every CVE with its own fix but no `fix_plan`.

## 0.5.6 (2026-12-15)

### Documentation
- Keys: API plan customers make, rotate and revoke keys on the developer dashboard
  (breachspider.com/developers/billing). The README no longer sends them to a web app screen.
- The deprecation warning for `watchlist`, `reports` and tickets, and the Windows guide, no longer refer to the web
  app. No code behavior changed.

## 0.5.5 (2026-12-07)

### Documentation
- `correlate.correlate()` and `correlate.check()` docstrings now state the per-request limit of each plan: free trial
  25, Developer 25, Professional 100, Business 200 devices per call. They used to say only "up to 200", which is the
  Business limit. No code change.

## 0.5.4 (2026-12-06)

### Changed
- A 403 `PLAN_NO_BATCH` (a key on a plan without batch jobs, such as Developer, submitting a batch) now raises
  `ScopeError`, like the other scope refusals. It used to raise a plain `ForbiddenError`. `ScopeError` is a subclass of
  `ForbiddenError`, so existing `except ForbiddenError` code still catches it. The key itself is valid; batch jobs are
  included from the Professional plan.

## 0.5.3 (2026-12-06)

### Changed
- A 403 `INTEGRATION_SCOPE` (an integration testing key calling an action that is not included) now raises
  `ScopeError`, like `PARTNER_SCOPE` and `TRIAL_SCOPE`. It used to raise a plain `ForbiddenError`. `ScopeError` is a
  subclass of `ForbiddenError`, so existing `except ForbiddenError` code still catches it.

### Added
- `ScopeError.reason`: for integration testing keys, `route_not_included` (the action is not part of integration
  testing), `key_read_only` (make a read-write key) or `account_read_only` (ask for read-write access). `None` for
  other scope errors.
- README: an "Integration testing keys" section with the limits, the SDK calls that work and what is not included.

## 0.5.2 (2026-11-30)

### Changed
- Documentation only: the README links the trial form (https://breachspider.com/developers/start) directly, the
  vendor example comment shows the name the API returns (`Schneider Electric`), and PyPI shows "Homepage" (the
  developer page) and "Free trial" links. No code changes.

## 0.5.1 (2026-11-12)

### Fixed
- `correlate.correlate()` and `correlate.check()` use a 90 s timeout (at least; a larger client timeout is kept). The
  default 30 s failed `check()` calls of about 68 or more devices, which take about 0.2 s per distinct device
  server-side (200 distinct devices take about 40 s).
- A client timeout on a POST is no longer retried automatically (the same batch would time out again, and may already
  have been metered). It raises the new `RequestTimeoutError` (a subclass of `APIConnectionError`) with
  `retryable=False`, `action="reduce_batch"` and `detail={"max": 50}`. GET requests still retry as before.

### Added
- `Client.request(..., timeout=...)`: per-request timeout.

## 0.5.0 (2026-11-08)

### Deprecated
- `client.watchlist`, `client.reports`, `environments.tickets()` and `environments.create_ticket()` emit a
  `DeprecationWarning`: they call web app routes that are not part of the documented API
  (https://breachspider.com/docs/api/overview/). They still work today; once API keys are limited to the documented
  API they will answer `403 NOT_IN_API`. Everything else in the SDK (correlate, check, Windows, batches, CVEs,
  catalog, inventory sync) is the documented API and is unchanged.

## 0.4.0 (2026-11-02)

### Added
- `client.batches`: asynchronous batch jobs. `submit()` queues up to 5,000 devices (`kind="devices"`, the assets of
  `correlate.correlate`) or 1,000 Windows hosts (`kind="windows_hosts"`, the hosts of `windows.check`) and returns at
  once; `get()`, `results()` (every finished item in submission order, across pages), `cancel()` and `wait()` (polls
  with exponential backoff and jitter until the job finishes). Each result is exactly the sync endpoint's object.
  `submit()` sends an `Idempotency-Key` (a new random one unless you pass your own) so a retried submit returns the
  original job. `BatchJob` is exported. Batches are enabled per API key; for other keys the routes answer 404
  (`NotFoundError`).
- `Client.request(..., headers=...)` adds request headers (authorization cannot be replaced).

## 0.3.7 (2026-10-27)

### Added
- `CorrelateResult.status_hash` and `status_facts`: the known-exploited flags of the matched CVEs, lifecycle and firmware
  currency of each result, and their hash. A status can change while `result_hash` stays the same.
- `correlate.check(..., min_confidence=...)`: sends `options.min_confidence`, the value the earlier `correlate()` call
  used, so the hashes are recomputed under the same gate (the API default stays `MEDIUM`).
- `CheckResult.findings_changed`, `status_changed`, `current_status_hash`, `current_status_facts` and `reasons` when
  the asset was sent with `status_hash` (and optionally `status_facts`). Additive: without `status_hash` the response
  and `CheckResult` are as before, and `changed` still means the findings changed.
- The shipped OpenAPI document describes these fields.

## 0.3.6 (2026-10-26)

### Added
- `VERSION_NOT_USED_FOR_RESOLUTION` in `WARNING_CODES`: a version was sent but has no numeric form the resolver can use
  (for example `R3.02.10`). It replaces the earlier `NO_VERSION_SUPPLIED` in that case; the version is still used for
  CVE matching. Additive: results and `result_hash` are unchanged.

## 0.3.5 (2026-10-25)

### Added
- `WARNING_CODES` and `describe_warning(code)`: the warning codes correlate-cves returns, with a one-line meaning
  (as documented in the API field reference). Unknown codes stay on results unchanged and `describe_warning` returns
  `None` for them.

## 0.3.4 (2026-10-11)

### Added
- `UsageLimitError` also for HTTP 429 `QUOTA_EXCEEDED`, the monthly per-key device-check allowance (announced before it
  is enforced). `used`, `limit`, `remaining`, `requested` and `resets_at` are set; not retried automatically
  (`action` `wait_until_reset`).

### Docs
- Correlate docs: the `score` sort is CVSS, then EPSS (BCS left the ranking on 2026-10-05).

## 0.3.3 (2026-10-01)

Includes everything below from 0.3.2, which was a TestPyPI-only build and was not released to PyPI.

### Fixed
- `BatchTooLargeError` is also raised when only `error.detail.error` says `batch_too_large` (the shape API v1
  correlate-cves used before it gained the `BATCH_TOO_LARGE` code), not just on the `BATCH_TOO_LARGE` and
  `TRIAL_BATCH_LIMIT` codes.

## 0.3.2 (TestPyPI only)

### Behavior change
- **Retries follow the API's retry guidance.** The client retries an error only when the API marks it `retryable`,
  waiting the server's `retry_after_seconds` (or `Retry-After`) when given, else exponential backoff. Non-retryable
  errors are raised at once: a used-up partner or trial quota (`429 PARTNER_LIMIT` / `TRIAL_ENDED`), which 0.3.1
  retried pointlessly, is no longer retried. Server errors (5xx) the API marks retryable are now retried too
  (0.3.1 retried only 429), except a gateway timeout (504/524) on a POST, which may already have been processed and
  metered and is raised for the caller to decide. Responses without guidance (Cloudflare's own 429 and 524 pages) fall back to the
  status: 429 and 5xx are retried, everything else is not.

### Added
- Every exception exposes `retryable`, `retry_after_seconds` and `action` (`retry_later`, `wait_until_reset`,
  `reduce_batch`, `fix_input`, `use_different_key`, `contact_us`), and `APIError` also `reset_at`. README: "Retry
  guidance".
- Exception classes for the partner and trial error codes, so they can be caught by type:
  - `ScopeError` (403 `PARTNER_SCOPE`, `TRIAL_SCOPE`): the key cannot call this endpoint. Subclass of
    `ForbiddenError`.
  - `TrialEndedError` (403 `TRIAL_ENDED`): `reason`, `ended_at`, `contact_url`. Subclass of `ForbiddenError`.
  - `UsageLimitError` (429 `PARTNER_LIMIT`, and `TRIAL_ENDED` with reason `limit`): `used`, `limit`, `remaining`,
    `requested`, `resets_at`. Subclass of `RateLimitError`.
  - `BatchTooLargeError` (413 `BATCH_TOO_LARGE`, `TRIAL_BATCH_LIMIT`): `max`, `received`. Was a plain `APIError`.
  Existing `except ForbiddenError` / `except RateLimitError` / `except APIError` code keeps working.

## 0.3.1 (2026-10-01)

### Added
- **Stateless Windows checks:** `client.windows.check(hosts)` (`POST /api/v2/assets/check-windows`) returns the same
  per-CVE decisions as `correlate()` but stores nothing and needs no environment. Any API key works, read-only
  included. `client.windows.check_batched()` sends calls of 25. Each host carries `result_hash`
  (`WindowsHostResult.result_hash`); `WindowsResponse.stored` is False.
- `client.windows.check_changes(hosts)` (`POST /api/v2/assets/check-windows/changes`): send host facts with their
  `result_hash` and learn which hosts changed, up to 200 per call, without storing anything. New models
  `WindowsChange` and `WindowsChangesResponse`.

### Behavior change
- **Windows (API v2): at most 25 hosts per call** (was 200), matching the API, which now refuses more with
  `413 BATCH_TOO_LARGE`. A full host response takes about 1.8 seconds, and 200 hosts ran past the 100 second limit for
  responses through breachspider.com. `client.windows.correlate()` raises `ValueError` above 25;
  `client.windows.correlate_batched()` now sends batches of 25 by default (maximum 25).

### Changed
- README: API keys no longer say they require the Professional tier. Free trial keys and partner keys are available
  at breachspider.com/developers.
- README: the quota example uses `correlate` (works with every key type) instead of `cves.search`; the CVE search
  section notes that search needs a partner or customer key, not a trial key.
- docs/correlate.md: the example shows the live result (security patch 3.11.2, source `manual_curation`) and reads
  the key from `BREACHSPIDER_API_KEY`.
- Government ICS advisories are described as such in prose. API field names such as `cisa_ics_advisories` are
  unchanged.

## 0.3.0 (2026-09-30)

### Added
- **Vendor advisory links in API v1 correlate.** Each CVE's `references.vendor_advisories` is now filled with the
  vendor's own advisories (`{url, title, source}`) instead of always being empty. A link is included only when it is
  on the matched vendor's own domain and NVD tagged it `Vendor Advisory` (`source: "nvd_vendor_advisory"`) or the
  vendor, as the CVE's CNA, published it (`source: "vendor_cna"`). No link is constructed or guessed; `title` is
  `null` (NVD references have no titles). `patch.patch_url` and `result_hash` are unchanged.
- `CorrelatedCVE.vendor_advisories` (list of the new `VendorAdvisory` model).
- **More references in API v1 correlate.** Each CVE now also has `references.cve_org_url` (the official CVE record)
  and `references.other_references`: every other NVD reference as `{url, tags, provided_by}`, not vendor-verified,
  capped at 25 per CVE, with `references.other_references_total` giving the full count (full list on `nvd_url`).
- `vendor_advisories` also covers 58 vendors' advisory domains that differ from the vendor name (for example android.com for
  Google), each approved on NVD evidence; on those domains only NVD `Vendor Advisory`-tagged links count.
- `vendor_advisories` also includes the vendor advisory that the government ICS advisory's CSAF document states for the CVE (a `self`
  reference), when it is on the matched vendor's own domain (`source: "cisa_csaf_vendor_reference"`, with the advisory's title).
- **Government ICS advisories.** Each CVE's `references.cisa_ics_advisories` lists the government ICS advisories that name it
  (`{advisory_id, url, title, published}`), from the advisories' own CSAF documents; the URL is the page each document states.
- **The same references on every CVE-returning endpoint:** `GET /api/v1/cves/{id}` (vendor context = the CVE's catalog
  vendors) and the v2 Windows results (each CVE gains a `references` object). New SDK model `CisaIcsAdvisory`;
  `CorrelatedCVE.cisa_ics_advisories`; `WindowsCVE.references`.
- `CorrelatedCVE.cve_org_url`, `CorrelatedCVE.other_references` (list of the new `OtherReference` model) and
  `CorrelatedCVE.other_references_total`.

## 0.2.0 (2026-09-26)

### ⚠ Behavior change (API, affects every correlate caller)
- **The API now returns each asset's CVEs in `priority` order by default**: confirmed for the asset's version,
  then known-exploited, then public exploit or proof-of-concept available, then fix available (directly installable
  before ESU-required), then BCS, CVSS and EPSS. This applies to `POST /api/v1/assets/correlate-cves` and to every
  API v2 Windows endpoint. **To keep the previous order, pass `sort="score"`.** `result_hash` is unchanged and does not
  depend on the order, filters or page.
- For API keys, `include_capec` now defaults to `false` and each asset's CVE list is paged at 250 per page on v1
  (`cves_page.has_more`; use `cve_page_size` up to 1,000, or the new `all_cves()` / `iter_asset_cves()` helpers).

### Added
- `client.correlate` (API v1): `correlate()`, `check()`, `iter_asset_cves()` / `all_cves()` (fetches every CVE page
  for an asset). Options: `sort` (`priority`, `score`, `exploit`, `newest`; validated client-side), filters
  `confirmed_only`, `known_exploited_only`, `fix_available_only`, `min_confidence`, `include_capec`, `cve_page`,
  `cve_page_size`.
- `client.windows` (API v2 Windows patch level): `correlate()` (JSON), `correlate_csv()` (multipart; path, text or
  bytes), `results()`, `correlate_batched()` (splits host lists into calls of 100 or fewer), `iter_host_cves()` /
  `all_host_cves()`; optional paging (off by default) and the same sort and filters.
- Typed models: `CorrelateResponse`, `CorrelateResult`, `CorrelatedCVE`, `CheckResult`, `Fix`, `FixGroup`, `FixPlan`,
  `FixPlanStep`, `FixSummaryItem`, `CvePage`, `WindowsResponse`, `WindowsHostResult`, `WindowsCVE`, `RejectedHost`,
  and `SORT_MODES`.
- New response fields surfaced: `priority_rank`, `priority_reason`, `fix` per CVE; `fix_groups` and `fix_plan` per
  asset (derived plans carry a note to confirm the target release in the vendor's advisory); `data.fix_summary`
  per call; `cves_page.total_unfiltered`; `meta.sort` and `meta.filters`.
- `firmware_version` is documented: the API uses it for matching when `version` is empty (`VERSION_FROM_FIRMWARE`).
- API v2 "every host refused" (HTTP 422 with `data.rejected`) is returned as a `WindowsResponse` with
  `all_refused = True` instead of raising.
- OpenAPI 3.1 document for the correlate and Windows endpoints: `openapi/breachspider-openapi.json`.
- Guides `docs/correlate.md` and `docs/windows-v2.md`; runnable examples for every endpoint in `examples/`.
- Tests against responses recorded from the live API (`tests/fixtures/`), plus an OpenAPI validity test.

### Changed
- API: `meta.matcher` on v1 correlate responses now reads `stateless; same rules as stored matching`; it
  previously named an internal database view. The value is informational; the SDK does not parse it.
- `429` handling now honors the per-key limiter's `error.detail.retry_after` when no `Retry-After` header is sent.
- `Client.request()` accepts `data=`/`files=` (multipart) and `accept_statuses=`.

## 0.1.0 (2026-07-19)

- First release: CVEs, catalog, environments, reports, watchlist; pagination; 429 backoff; typed errors; quota headers.

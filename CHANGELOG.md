# Changelog

All notable changes to this module. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added: check.dns_posture@1 (DNS posture)

- New capability `check.dns_posture@1` in the taxonomy: routed, cross-cutting (the platform's DNS checks run it on a platform-owned sensor; it is no workflow node), phase `discover.passive`, tier 0, in `root_domain`.
- New package `dnsposture`: the input (`domain`, at most 50 `names` at or below it, `sets`, at most 75 `dkim_selectors`), the typed raw answers, and the collector (`Collect`) as pure code over an `Asker`: a sensor and a platform that asks its own resolver collect the same facts. Sets: `email`, `dnssec`, `presence`, `caa`, `delegation`, `dkim`.
- Bounds: only names of the domain, or names an answer led to; a name server with a private or reserved address (`addrscope`) is reported as `private_address` and never asked; one collection takes at most 80 seconds, also when the zone is slow or the `Asker` hangs, and stops after five questions in a row without a response; a name server that did not answer is asked once. A set that was cut says so and why.
- The module has no public suffix list, so `CheckInput` accepts a public suffix such as `co.uk`: the signer and the sensor must each refuse one.
- `Validate` and `Decode`: the platform replays the same rules over a sensor's answer. An answer the rules would not have asked for is dropped and counted, and a set that lacks an answer it needs is not complete.
- `dnsposture/zones`: 21 recorded zones (input, replies, the questions asked in order) for the conformance tests of every implementation.
- Additive: no existing package changes behaviour.

### Added: secretref kind connector_key

- Kind `connector_key` (class target): the API key pair of a system of the organization's own that a connector reads, entered in the console. `Ref` is the integration id; consumer `connector` (the sensor's command handler, never a tool process); audience `endpoint` (only the endpoint the signed job names); always required, local policy `never`. Value `ConnectorKey{access_key, secret_key}`: both present, at most 512 bytes, printable ASCII without spaces or header separators; it never prints its keys.
- An older sensor refuses a job that requires this kind (`secret_kind_unsupported`), as for any kind it does not know.

### Added: syncfeed (sync-feed/v1)

- New module `github.com/openctemio/contract/syncfeed` (Go 1.26, depends only on the root module): the contract between an attack-surface source outside a customer network and a platform inside it. Neither side listens on a port: objects pass through a mailbox (an object store bucket, an HTTPS outbox, a directory).
- Objects: `Seal` (and `SealChained`, which also returns the digest the next object names) signs with the writer's Ed25519 key and seals with HPKE (ML-KEM-768+X25519, HKDF-SHA256, ChaCha20-Poly1305) to the reader's pinned key; the signature and the HPKE info bind the kind, the link and the sequence number, so a renamed, moved or re-labelled object does not open. `Open` checks the pinned signer. Object names hold a link token (a hash of the link id) and a zero-padded sequence number, nothing else; `ValidName` refuses any other path.
- `Cursor.Advance` accepts only the next sequence number that names the previous object's digest, and refuses replay, rollback, gaps, forks and issue times ahead of the clock.
- `Scope` is the only document that leaves the platform: public roots, public ranges, exclusions, the subset allowed active checks, the pace, the applied page, a resync request and an expiry. `BuildScope` leaves out internal addresses, internal names (single labels, `.local`, `.internal`, `.corp`, `home.arpa` and other special-use names) and ranges that overlap an internal block, and lists each; `Scope.Validate` refuses a document that holds one. `InScope`, `AddrInScope` and `ActiveAllowed` are the checks the edge applies; exclusions win.
- `Page` carries CTIS reports (bounded, decoded by the receiver), `Gone` entries ("not seen", never "fixed") and the source adapter that produced them. `DecodePage` and `DecodeScope` bound the compressed and decompressed size and the JSON depth, and refuse unknown members and trailing data.
- Pairing with one code: `NewPairingCode` (80 bits), `SealOffer`/`OpenOffer` (AES-256-GCM under a key derived from the code, signed by the platform's link key, 30 minutes), `SealHello`/`OpenHello`, and `PairingCheck`, the 12-digit check both sides show so a person can confirm that no key was swapped.
- A mailbox has no listing: `Index` (`SealIndex`/`OpenIndex`, the one object a writer replaces, at `IndexName`) says which pages the writer holds, so a reader finds a gap; an older index is refused. `WriterOf` says which side may write a name, for per-side mailbox credentials.
- Fuzz targets for `Open`, `DecodePage`/`DecodeScope` and `OpenOffer`.

### Added: edgeprotect knows Vercel's firewall

- `edgeprotect.Vendor` `vercel`: a challenge (`X-Vercel-Mitigated: challenge`, or the checkpoint page served by Vercel with 403/429), a deny (`X-Vercel-Mitigated: deny`) and the fronted marker (`X-Vercel-Id`). A scanner match on Vercel's checkpoint page was read as the application's answer.

### Added: lookup.ct@1 (Certificate Transparency lookup)

- New capability `lookup.ct@1` in the taxonomy: routed, cross-cutting (the platform's certificate monitoring runs it; it is no workflow node), phase `discover.passive`, tier 0, in `root_domain`, out `hostname`. No packet reaches the domain's hosts; the sensor asks public CT search services only.
- New package `ctlookup`: the input (`domain`, optional Cert Spotter cursor `after`), the typed answer (`records` with source, entry id, DNS names, issuer, serial and validity; `source_status` per source with `ok`, `rate_limited`, `unavailable` or `too_large` and an optional `retry_after_s`), the vendor hosts (`crt.sh`, `api.certspotter.com`), the bounds, and `Validate`, which the sensor and the platform both apply: names outside the queried domain are dropped and counted (a leading wildcard label is kept in canonical form, `Wildcard` reads it), repeated records dropped, unreadable times cleared; an unknown source or state, or an answer over the bounds, is refused as a whole.
- The `certspotter` provider key slot now also serves the `ctlog` tool (same host, `api.certspotter.com`).
- Additive: no existing package changes behaviour.

## [1.6.0] - 2026-11-07

### Added: identity package (User-Agent rotation)

- New package `identity`: `CheckUserAgent` and `CheckUserAgents` (1 to 256 printable ASCII characters, no line break, no leading or trailing space; at most 200 values, none twice), `CheckKey`, `CanonicalHost`, and `SelectIndex` / `SelectUserAgent`, the rule that picks one value of a rotation list per (scan run key, target host).
- The choice is sticky (every request of a run to a host carries the same value, whatever the port, scheme or case) and spreads runs and hosts evenly (HMAC-SHA-256 keyed by the run key over a fixed label and the canonical host). The rule is versioned by its label; a test pins its output.
- Additive: no existing package changes.

## [1.5.1] - 2026-11-05

### Fixed: release of 1.5.0

- The v1.5.0 tag points at a commit without its changelog section, so its release was not published. 1.5.1 has the same code; use 1.5.1.

## [1.5.0] - 2026-11-05

### Changed: capture.screenshot@1 is routed

- `capture.screenshot@1` goes from `planned` to `routed` (tier 1, phase `discover.active`). The act is stated: a headless browser loads a web origin with GET and HEAD only, to the job's targets and web scope only, with no WebSocket or WebRTC connection and no download, under a time budget, and the picture is capped in pixels and size.
- It reports on its input origin (`extra_outputs: asset:web_origin`, no output port of its own): the origin's `properties.web_evidence` (the platform's web evidence shape). Outputs select `assets[type=web_origin]` with `value` and `properties.web_evidence`; `web_application` is no longer named (no implementation emits it).
- Params: `page_timeout` (5-60 seconds), `full_page` (boolean), `max_requests` (10-500 per page). The major stays 1 (contract versions stay v1 before 1.0); the capability had no implementation.

## [1.4.0] - 2026-11-05

### Changed: service detection is routed

- `detect.services@1` goes from planned to routed (tier 1, phase `discover.active`, still major 1). Credential-free handshakes on known open ports only: the server's first bytes, protocol greetings and a TLS handshake, never a login, bind or state-changing command, never a range. Params: `ports` (port_list filter), `transports` (`tcp`, `udp`; tcp when unset, udp is opt-in), `depth` (`fast`, `thorough`; fast when unset), `rate` (1-1000 services per second), `timeout_ms` (100-10000). Outputs unchanged: a `service` asset with `value` and an application protocol or a product.

## [1.3.1] - 2026-11-05

### Security: webpath deny paths hold for every spelling a server reads

- `Denied` reads a deny path both as written and percent-decoded: an exclusion stored as `/files/My%20Docs` now denies `/files/My Docs/a.bak` (before, an escaped deny path never matched, since requests are compared decoded).
- `Denied` reads a `*` segment of a deny path as any one segment, as the platform's path exclusions do: `/tenants/*/admin` denies `/tenants/acme/admin/x` (before, `*` was compared literally).
- Paths are compared case-folded to ASCII (U+017F is `s`, U+212A is `k`), with trailing dots and spaces of each segment dropped (`/admin./x` is `/admin/x`), and `Readings` adds the path a server that decodes twice sees (`/%252e%252e/admin`). `Under` must hold for that reading too.
- `CleanDeny`: the stored form of a deny path (decoded and cleaned like a request path; dot segments and encoded separators refused).
- `CheckCandidate`: a guessed candidate path may hold no `%25` and no byte outside ASCII, raw or decoded.

## [1.3.0] - 2026-11-05

### Added: package webpath, the one reading of a web request path

- `CleanPath`: the path a server sees (percent-decoded, backslashes as slashes, dot segments resolved); encoded slashes, backslashes and NUL, control characters and `..;` are refused.
- `Readings`, `Denied` (case-insensitive prefix, over-blocking on purpose, every reading incl. the one without `;params`) and `Under` (segment boundary): the platform filters planned paths and the sensor's web scope refuses requests with the same code.
- `Destructive` and `DestructiveVerbs`: a path that names a state-changing action (`/logout`, `/log-out`, `/admin/deleteUser`, `/resetPassword`) is never requested by discovery and never followed by a crawler.

### Added: web path discovery capabilities

- `enumerate.web_paths@1` (routed, tier 1, phase `discover.active`): request platform-supplied candidate paths on a web origin with GET or HEAD only and report the ones that answer differently from the origin's calibrated not-found response, as endpoints with status, content type, size and a body hash (never the body). Params: `lists` (`derived`, `s`, `m`, `l`), `extensions` (`auto`, `none`, `backup`), `max_requests_per_origin` (50-100000), `rate` (1-50 requests per second), `exclude_paths`. There is no recursion param: the platform plans each level.
- `enumerate.web_params@1` (later, tier 2): reserved for query parameter discovery; not runnable, and its params may change before the first implementation.

## [1.2.0] - 2026-11-05

### Added: package secretref, the contract of task secrets

- `Set` and `Ref`: the secret refs a signed job carries in its payload member `secrets` (names only, never values), each with a kind, a class (`provider` or `target`, by what the value opens), the tool slot it fills, its audience (where the value may be sent), its consumer (the tool or the egress forwarder) and its local policy (`allow`, `never`, `only`). At most 64 refs.
- Kinds `provider_key` (a third-party source key; class provider, audience the provider's registry hosts) and `egress_proxy` (the job's proxy pool credentials; forwarder only, never local). Target kinds use the same shape: a target credential fills a slot and goes to the task's targets only.
- The fetch: `FetchRequest` (lease epoch, refs, single-use reply key, inside the signed body), `SealedAnswer` (HPKE suite 1, key id, sealed bytes), `Info` (the HPKE info binding sensor, command, epoch and request body), `Answer` and `Answer.Check` (the sensor's check of an opened answer).
- The provider registry (`providers.json`): every provider's key format, the hosts a tool sends its key to, and for keys that name their endpoint, the anchored host rule. `Provider.ValidateKey` is the one key validator of the platform and the sensor; `Provider.Audience` gives the hosts a key may reach. Errors never repeat a key.

## [1.1.1] - 2026-11-03

### Fixed: two output rules still named 1.x members

- `scan.ports`: one rule, service assets with `technical.service.port` and `technical.service.transport`. The `ip_ports` shape (ports grouped under `technical.ip_address.ports[]`) is removed, since CTIS 2.0 has no such member; the remaining rule has no shape name.
- `check.tls`: `technical.certificate.sha256_fingerprint` (was `fingerprint`).

## [1.1.0] - 2026-11-03

### Changed: capability output rules name CTIS 2.0 members

The output rules no longer require opaque `properties` keys (CTIS 2.0 gives `properties` no meaning) or removed 1.x members:

- `discover.subdomains`: `value` (the root domain is derived by the receiver).
- `monitor.web_content`: `extensions` (the captures are `extensions["io.openctem"].web_content`).
- `intel.passive`: `source_refs` instead of `properties.source`.
- `lookup.asn` ranges: `technical.ip_address.asn`.
- `discover.hosts`: `last_seen_at` instead of `properties.live_by`.
- `scan.ports` shape `open_port_assets`: `technical.service.port` and `technical.service.transport` (the host is in the service value `host:port/transport`).
- service detection: `technical.service.app_protocol` or `technical.service.product`.
- `probe.http`: `technical.http.status_code`; technology detection: `technologies`; `capture.screenshot` (planned): `value`.
- Findings: `asset_value` and `vulnerability.cve_id` removed from the rules (`asset_ref` is required in 2.0; `vulnerability.ids`); `evidence` is `evidence_items`.

## [transfer 1.0.1] - 2026-11-03

### Fixed: go directive of the transfer module

- `github.com/openctemio/contract/transfer` declares `go 1.26.0`, the minimum its dependencies need (1.0.0 declared 1.27.0, which forced consumers on Go 1.26 to upgrade). CI tests it on Go 1.26 and 1.27 and refuses a `go` directive newer than the consumers' Go.

## [1.0.0] - 2026-11-03

First release. The packages moved out of the CTIS repository, with their history, when CTIS became a pure document format.

### Added: the orchestration packages

- `capability`, `tooloption`, `settings`, `outcome`, `politeness`, `edgeprotect`, `addrscope` and `source` in the root module `github.com/openctemio/contract`, with no dependency outside the standard library.
- `transfer` as the nested module `github.com/openctemio/contract/transfer`.

### Changed: no dependency on the CTIS document package

- `capability` declares its own `AssetType` names, which follow CTIS 2.0: `domain_name` (was `domain` and `subdomain`), `web_origin` (was `website` and `http_service`), `host` (was `server` and `compute`), `service` (was `open_port` and `service`), `identity` (was `iam_user`, `iam_role` and `service_account`), `kubernetes_cluster` (was `kubernetes`), `ip_range` (was `network`). `discovered_url` is gone; a crawl reports endpoints. `cloud_resource`, `container_image` and the other additive types are declared.
- `Capability.Check` takes a decoded JSON document (`map[string]any`) instead of a CTIS report value.
- Rule paths are checked for form only; the platform checks them against the CTIS schema.

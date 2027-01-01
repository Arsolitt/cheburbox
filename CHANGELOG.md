# Changelog

## [v0.5.0](https://github.com/Arsolitt/cheburbox/compare/v0.4.2...v0.5.0) — 2027-01-01

### AmneziaWG 3.1 random trailers

To enable random trailers, set `"version": "3.1"` and `"random_trailers": true` inside the server inbound’s `amnezia` block. Trailers are off by default. Enabling them without an explicit `"3.1"` version fails validation.

Cheburbox applies the setting to both ends of the tunnel and to `vpn://` profiles. It aligns the four packet prefixes (`S1`–`S4`) to at least 12 bytes without rotating existing 3.x keys. Turning trailers off again keeps the adjusted sizes.

**Before enabling trailers**, check that both ends support them. Deploy the regenerated server and peer configurations together and re-import any affected profiles.

### Native sing-box services

Define services in the top-level `services` array of `cheburbox.json` instead of editing the generated `config.json` after each run. Cheburbox checks the definitions during generation. The deployed sing-box build must also support the services you select.

## [v0.4.2](https://github.com/Arsolitt/cheburbox/compare/v0.4.1...v0.4.2) — 2026-11-04

### Matching credentials across servers

Adding an AmneziaWG peer could force Cheburbox to generate the same server twice in one run. The second pass could issue new credentials while clients kept the first set, causing authentication failures even when both configurations came from the same command.

Cheburbox now reuses the first set of credentials, including Hysteria2 user and obfuscation passwords. If you have mismatched configurations, regenerate the affected servers and clients together and deploy the matching outputs.

## [v0.4.1](https://github.com/Arsolitt/cheburbox/compare/v0.4.0...v0.4.1) — 2026-11-04

### Hysteria2 TLS handshake fix

New self-signed certificates use ECDSA P-256 instead of Ed25519. This fixes TLS handshake failures caused by the sing-box Hysteria2 QUIC listener rejecting Ed25519 certificates.

**Existing deployments:** Normal generation reuses a certificate if its DNS names still match. If an affected listener still uses an Ed25519 certificate, replace that certificate and key, then update the certificate pin on clients. Avoid `--full-reset` for a certificate-only change: it also rotates unrelated credentials.

## [v0.4.0](https://github.com/Arsolitt/cheburbox/compare/v0.3.0...v0.4.0) — 2026-10-27

### Subscription nodes in outbound groups

Declare remote subscriptions in the top-level `providers` array. A `selector` or `urltest` group can now combine subscription nodes with static outbounds. List provider tags in the group’s `providers` field or set `use_all_providers` to `true`. Use `include` and `exclude` regular expressions to filter nodes by name.

### Configuration changes

- **Remote rule sets:** Generation now rejects a non-empty `download_detour` in `route.rule_sets`. Replace `"download_detour": "proxy"` with `"http_client": {"detour": "proxy"}`, using your outbound tag. Subscription providers still accept `download_detour`.
- **TUN inbounds:** Remove `endpoint_independent_nat`. Cheburbox no longer emits this setting because sing-box 1.14 always uses endpoint-independent NAT.

## [v0.3.0](https://github.com/Arsolitt/cheburbox/compare/v0.2.1...v0.3.0) — 2026-10-16

### AmneziaWG 3.x transport protection

Set `amnezia.version` to `"3.0"` or `"3.1"` on an AmneziaWG inbound to enable header protection in server configurations, peer configurations and `vpn://` profiles. Omitting the version keeps the 2.0 behavior. This release does not enable random trailers.

Switching between 2.0 and 3.x regenerates the shared transport settings but preserves the WireGuard private key. Use 3.x-compatible software on both ends, deploy the updated configurations together and re-import affected profiles.

### Prebuilt binaries and container image

- Download standalone binaries for Linux and macOS on x86-64 and ARM64. Verify downloads against `checksums.txt`.
- Run the Linux container on either architecture with `ghcr.io/arsolitt/cheburbox:0.3.0`.
- Run `cheburbox version` to identify the installed release and build revision.

## [v0.2.1](https://github.com/Arsolitt/cheburbox/compare/v0.2.0...v0.2.1) — 2026-08-01

New SOCKS5 and Hysteria2 passwords use unpadded URL-safe Base64. Hysteria2 share links no longer need to escape `+`, `/` or `=` in newly generated passwords, including obfuscation passwords.

Existing passwords stay unchanged. There is no need to redistribute working links.

## [v0.2.0](https://github.com/Arsolitt/cheburbox/compare/v0.1.0...v0.2.0) — 2026-08-01

- **SOCKS5 inbounds:** Use `"type": "socks"` and provide `users` for username/password authentication. Cheburbox generates a password for each user and reuses it on subsequent runs. A listener with no configured or retained users accepts unauthenticated connections.
- **AmneziaVPN profile names:** Imported profiles now take their display name from the outbound tag. For example, `edge-awg-stealth` appears as `edge-stealth` in the app. The `.vpn` filename still uses the original tag.
- **Source builds:** Use `make build` or `make install` to include the protocol support needed for built-in validation of WireGuard, AmneziaWG and Hysteria2. The Docker build includes the same protocol support.

## [v0.1.0](https://github.com/Arsolitt/cheburbox/tree/v0.1.0) — 2026-07-13

Generate sing-box-extended configurations for a fleet of servers from one `cheburbox.json` or `.cheburbox.jsonnet` file per server.

- Define VLESS, Hysteria2, TUN and AmneziaWG inbounds. Cross-server references provision users and peers automatically. Keep generated `config.json` files so subsequent runs can reuse credentials.
- Check server references and generated configurations with `cheburbox validate`.
- Export VLESS and Hysteria2 client settings with `cheburbox links`, or create AmneziaVPN import profiles with `cheburbox generate --vpn-link <peer-server>`.
- Compile JSON rule sets to `.srs` with `cheburbox rule-set compile` or declare them in `route.custom_rule_sets` for automatic compilation. In this version, `generate --dry-run` still writes compiled rule sets.

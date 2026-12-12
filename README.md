# proxy-rules

Rule sets for Surge, mihomo, and sing-box from one source. Each rule set is a list of domains and IP ranges for one
type of traffic. Clients select the policy for each rule set.

## Files

A daily build makes a release when a rule set changes. Get the files of the newest release from this URL:

```text
https://github.com/Winn-Gaoti-Studio/proxy-rules/releases/latest/download/<file>
```

| Client | File | Contents |
| --- | --- | --- |
| Surge | `<set>.list` | `DOMAIN`, `DOMAIN-SUFFIX`, and `IP-CIDR` rules with `no-resolve` |
| mihomo | `<set>-domain.mrs`, `<set>-ip.mrs` | Domains (`behavior: domain`) and IP ranges (`behavior: ipcidr`) |
| sing-box | `<set>.srs` | Binary rule set, version 3 |

A file exists only if the rule set has entries of its type. For example, most sets have no `-ip.mrs` file.
`counts.json` gives the number of entries in each set.

## Rule sets

Use the sets in this order. The first rule that matches a connection selects the policy. The policy column is a
recommendation.

| Order | Set | Source | Recommended policy |
| --- | --- | --- | --- |
| 1 | `ads` | local | REJECT |
| 2 | `ai-openai`, `ai-anthropic`, `ai-google`, `ai-xai`, `ai-cursor`, `ai-t3` | local | AI |
| 3 | `region-us` | local | United States |
| 4 | `images` | local | Images |
| 5 | `streaming` | upstream | Streaming |
| 6 | `telegram` | upstream | Telegram |
| 7 | `dev` | upstream | Proxy |
| 8 | `google` | upstream | Proxy |
| 9 | `proxy` | local | Proxy |
| 10 | `alipay-intl` | local | Proxy |
| 11 | `cn-direct` | local | DIRECT |
| 12 | `apple` | upstream | DIRECT |
| 13 | `microsoft` | upstream | DIRECT |
| 14 | `cn` | upstream | DIRECT |

`ai` is the union of the six `ai-*` sets. Use `ai` if all AI services use the same policy.

These order rules are important:

- `ai-google` must come before `google`. If not, Gemini traffic uses the policy of `google`.
- `streaming` must come before `google`. The upstream `google` list contains YouTube.
- `dev` must come before `microsoft`. The upstream `microsoft` list contains GitHub.
- `alipay-intl` must come before `cn-direct`. The international gateways are subdomains of `alipay.com`.

Surge has no `cn` file. A list of this size uses too much memory on iOS. In Surge, use `GEOIP,CN,DIRECT`.

## SFA bootstrap profile

`bootstrap/sfa-bootstrap.json` connects sing-box for Android (SFA) to a Tailscale network. It contains no secret,
no device name, and no tailnet name. Use it on a device that has no profile, for example after a new installation. Then
get your full profile through the tailnet.

![QR code that imports the bootstrap profile](docs/sfa-bootstrap-qr.png)

1. Install SFA.
2. In SFA, scan the QR code. SFA adds a remote profile with the name `tailscale-bootstrap`.
3. Start the profile.
4. Open the log of SFA, and open the Tailscale login URL in it.
5. Sign in to Tailscale. If your tailnet requires device approval, approve the device in the admin console.
6. Add your full profile with its tailnet URL, for example `https://<service>.<tailnet>.ts.net/<file>.json`.
7. Start the full profile. Keep the bootstrap profile for a later recovery.

The QR code contains this link. The jsDelivr URL is the first choice, because direct access to GitHub downloads is
not stable in some regions:

```text
sing-box://import-remote-profile?url=https%3A%2F%2Fcdn.jsdelivr.net%2Fgh%2FWinn-Gaoti-Studio%2Fproxy-rules%40main%2Fbootstrap%2Fsfa-bootstrap.json#tailscale-bootstrap
```

The same file is also in each release as `sfa-bootstrap.json`.

The two types of files use different URLs:

- The workflow makes the rule sets each day. A release keeps these files out of the Git history and keeps old
  versions. A client downloads the rule sets through its proxy.
- The bootstrap profile is a source file that changes rarely. A device downloads it before it has a proxy, thus it
  uses jsDelivr. After a change to `bootstrap/` on `main`, the workflow tells jsDelivr to refresh its copy.

The bootstrap profile sends `ts.net` names and Tailscale addresses through Tailscale. All other traffic connects
directly. SFA keeps the Tailscale login of the device for all profiles. The full profile must also contain a
Tailscale endpoint. If it does not, SFA cannot update the full profile while the full profile runs.

## Sources

- Local sets: the `rules/<set>.list` files in this repository.
- Upstream sets: the text lists of [meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat) (branch `meta`).
  These lists come from [domain-list-community](https://github.com/v2fly/domain-list-community) and from GeoIP data.
  `sets.toml` gives the upstream lists for each set.

## Rules for the local sets

- Add only the domains of public services. Do not add an entry that identifies one person or one account, for
  example a personal server or a private service.
- An `ai-*` set contains only the domains of the AI service itself. Do not add shared infrastructure, for example
  payment, error reports, generic Google APIs, or a CDN of many products. Do not add a domain that only redirects.
- Add a third-party domain to an `ai-*` set only if that service refuses access when its region is different from
  the AI service. Write the reason in a comment.
- Write one rule on each line: `DOMAIN`, `DOMAIN-SUFFIX`, `IP-CIDR`, or `IP-CIDR6`, a comma, and the value. Do not
  write a policy. Keyword and regular expression rules are not permitted, because mihomo `.mrs` files cannot
  contain them.
- Write a `region-<code>` set, for example `region-jp`, only when it has entries. A client cannot load an empty rule
  set.

## Checks

The build stops and makes no release when one of these conditions occurs:

- A source file has an incorrect line or a duplicate rule.
- An upstream list is not available.
- An upstream list is empty, or it has more than 30% fewer entries than in the previous release.
- A file of the previous release is missing. A client that refers to a missing file gets an error.
- The order in `sets.toml` does not obey a `before` constraint.
- `sing-box check` does not accept a profile in `bootstrap/`.
- An earlier set matches an entry of a local set before that local set. Thus that entry can never match.

If the build stops, the previous release stays the newest release. Clients continue to use its files.

## Development

Install [Nix](https://nixos.org/). Then do the tests and a build:

```sh
nix flake check
nix develop --command python3 -I tools/build.py --out dist
```

To add a rule set:

1. Write `rules/<set>.list`, or add the upstream lists to the set in `sets.toml`.
2. Add the set to `sets.toml` at its position in the match order.
3. Add the set to the table in this file.

## License

This repository uses the [GPL-3.0](LICENSE) license. The upstream lists come from meta-rules-dat (GPL-3.0) and
domain-list-community (MIT).

<div align="center">
  <h1>Zoneglint</h1>
  <p>See how public DNS resolvers differ in their answers and response times.</p>
  <p>
    <a href="https://github.com/nidr0x/zoneglint/actions/workflows/build.yml"><img src="https://github.com/nidr0x/zoneglint/actions/workflows/build.yml/badge.svg?branch=main" alt="Build"></a>
    <img src="https://img.shields.io/badge/Rust-1.88%2B-orange?logo=rust&logoColor=white" alt="Rust 1.88 or newer">
  </p>
  <p>
    <a href="#features">Features</a> &middot;
    <a href="#install">Install</a> &middot;
    <a href="#usage">Usage</a> &middot;
    <a href="#resolver-selection">Resolvers</a> &middot;
    <a href="#network-and-privacy">Network and privacy</a>
  </p>
</div>

<p align="center">
  <img src="assets/zoneglint-terminal.png" alt="Zoneglint comparing DNS answers and latency for news.ycombinator.com">
</p>

<p align="center"><sub>Sample run for news.ycombinator.com; resolver answers and timings can change between runs.</sub></p>

Zoneglint is an independent Rust implementation of the resolver comparison workflow used by [digga](https://github.com/knowald/digga).

## Features

- Measure DNS replies and response times from 14 resolver addresses across 10 built-in public providers.
- Watch replies arrive in the terminal, or choose plain-text table or JSON output.
- Check resolver agreement for each DNS outcome, including negative responses and empty answer sets.
- Add public IPv4 resolvers found through [public-dns.info](https://public-dns.info/) when needed.

## Install

Get a prebuilt binary from the [Releases](https://github.com/nidr0x/zoneglint/releases/latest) page:

| Platform | Release asset |
| --- | --- |
| Linux x86_64 | `zoneglint-x86_64-unknown-linux-gnu` |
| macOS Apple silicon | `zoneglint-aarch64-apple-darwin` |
| macOS Intel | `zoneglint-x86_64-apple-darwin` |
| Windows x86_64 | `zoneglint-x86_64-pc-windows-msvc.exe` |

To build from source, install Rust 1.88 or newer and run:

```sh
git clone https://github.com/nidr0x/zoneglint.git
cd zoneglint
cargo build --locked --release
```

Cargo writes the executable to `target/release/zoneglint`, or `target/release/zoneglint.exe` on Windows.

## Usage

Once the binary is installed or available on your `PATH`:

```sh
zoneglint example.com
zoneglint example.com --type MX --simple
zoneglint example.com --json
zoneglint example.com --servers cloudflare,quad9 --timeout 3s
zoneglint example.com --servers none --server "Home=192.168.1.53:5353" --include-system
zoneglint example.com --watch 5s --until-propagated --expect 93.184.216.34
zoneglint example.com --fetch --country US,DE --fetch-count 20 --simple
zoneglint cloudflare.com -t A,AAAA --transport doh --authoritative
zoneglint 1.1.1.1 -t PTR --simple
zoneglint cloudflare.com -t HTTPS --interactive
```

By default, queries use the `A` record type. You can query one or more types (`-t A,AAAA` or repeated `-t`): `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `SOA`, `PTR`, `SRV`, `CAA`, `HTTPS`, `SVCB`, `DS`, `DNSKEY`, `TLSA`, or `SSHFP`. Passing an IPv4 or IPv6 address with `-t PTR` automatically converts it to `.in-addr.arpa.` / `.ip6.arpa.`, and internationalized domain names are converted to Punycode.

| Option | Description |
| --- | --- |
| `--type`, `-t` | Set the DNS record type; default is `A`. |
| `--json` | Write one formatted JSON document. This cannot be combined with `--simple`. |
| `--simple` | Use a plain-text table. This mode is selected automatically when stdout is redirected. |
| `--timeout` | Set a positive timeout for each resolver, such as `5s` or `800ms`; default is `5s`. |
| `--servers` | Choose built-in providers using a comma-separated list of IDs (or `none`). |
| `--server` | Add a custom resolver (`IP`, `IP:PORT`, `[IPv6]:PORT`, or `LABEL=IP[:PORT]`). Repeatable. |
| `--include-system` | Include the operating system's configured DNS resolvers. |
| `--servers-file` | Load custom resolvers from a JSON or line-based text file. |
| `--fetch` | Discover and add resolvers from public-dns.info (cached locally for 24h). |
| `--fetch-count` | Set the discovery limit from 1 to 500; default is `30`. |
| `--country` | Filter `--fetch` resolvers by comma-separated ISO-3166 country codes (e.g. `US,DE`). |
| `--ipv6` | Include IPv6 resolvers when using `--fetch`. |
| `--refresh-cache` | Bypass and refresh the cached public-dns.info resolver list. |
| `--watch` | Re-run queries periodically (default interval `5s`). |
| `--until-propagated` | Exit `--watch` once all resolvers agree (and match `--expect` if set). |
| `--expect` | Assert expected DNS answer record or response code; exits `1` on mismatch. Repeatable. |
| `--sort` | Sort results by `catalog`, `latency`, `server`, `status`, or `location`. |
| `--transport` | DNS transport protocol: `udp` (with TCP fallback), `tcp`, `dot`, or `doh`. |
| `--authoritative`, `-a` | Query the domain's authoritative nameservers as a pinned baseline. |
| `--interactive`, `-i` | Keep full-screen interactive explorer open (`j`/`k` scroll, `s` sort, `f` filter, `Tab` type, `Enter`/`d` detail, `r` rerun, `q` quit). |
| `--no-color` | Disable colored output in the terminal (also respects `NO_COLOR`). |

## Resolver selection

The built-in IDs are `google`, `cloudflare`, `quad9`, `opendns`, `level3`, `verisign`, `comodo`, `dnswatch`, `alidns`, and `114dns`; together they cover 14 resolver addresses. IDs accept either uppercase or lowercase letters.

The `level3` selection uses an IP address listed in [Lumen's hosted VoIP network guide](https://docs.lumen.com/voip/equipment/configuring-your-network-for-hosted-voip-service/). The `verisign` resolver remains marked legacy because current first-party service documentation is unavailable.

When `--fetch` is enabled, Zoneglint reads `https://public-dns.info/nameservers.csv`. It accepts IPv4 resolvers with reported reliability of 95% or higher, with no more than two entries from each country. If discovery fails, the program warns on stderr and proceeds with the built-in list.

## Output and consensus

With a terminal attached to stdout, Zoneglint displays progress as replies arrive, including resolver location, answer TTL, CNAME chain context, and color-coded status/latency. Redirected output uses a dynamically sized plain-text table; use `--json` for machine-readable results. Concurrency is capped at 32 resolver queries.

The propagation summary groups results by DNS response code and normalized answer records. Empty answers and negative DNS responses count as valid outcomes, while timeouts and transport errors stay in the total without joining a group. The consensus is `null` when the leading group is tied or no valid DNS response was received, and all outcome groups are listed in the `groups` breakdown.

## Network and privacy

Zoneglint sends each requested query over UDP (with automatic TCP fallback on truncated or failed UDP replies) to the IP address of every selected resolver, without using the operating system's resolver. It does not keep query history or forward DNS requests to a Zoneglint service. It contacts public-dns.info only when you pass `--fetch`.

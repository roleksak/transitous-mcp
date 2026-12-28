# transitous-mcp

A small [MCP](https://modelcontextprotocol.io) server that finds train and bus
connections and returns short Slovak text that can be read aloud. It has one
tool, `find_connections`, and uses the [Transitous](https://transitous.org/) API.

It is a fork of [Movm/transitous-mcp](https://github.com/Movm/transitous-mcp)
(MIT). The generic API tools were removed, and a Go OAuth gateway was added, so
that Claude can use the server as a custom connector.

## Data and rules

- Data: Transitous and its [sources](https://transitous.org/sources/), including
  [OpenStreetMap](https://www.openstreetmap.org/copyright) contributors.
- Follow the [Transitous usage policy](https://transitous.org/api/):
  non-commercial use, open-source code, and a `User-Agent` with name, version
  and contact. The server makes no request without one.
- At most 20 requests per minute. Plans are cached for 60 seconds, stop names
  for 24 hours.

## Run

```bash
npx pnpm@10 install
npx pnpm@10 test
npx pnpm@10 build
TRANSITOUS_USER_AGENT="..." node dist/index.js          # stdio
(cd gateway && go test ./...)
```

For Fly.io, see `fly.toml` and `Dockerfile`. The server needs these secrets:

- `TRANSITOUS_USER_AGENT`: name, version and contact, for example
  `transitous-mcp/0.3.0 (https://github.com/your-name/transitous-mcp)`
- `OAUTH_OWNER_PASSWORD`: a long random password for the sign-in page
- `OAUTH_SIGNING_KEY`: a long random key that signs the tokens

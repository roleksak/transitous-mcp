# transitous-mcp

Public transport search (trains and buses) for Claude, also for voice use in the car.

## Facts
- Fork of `Movm/transitous-mcp` (MIT). Remote `upstream` is fetch-only.
- `src/` is the MCP server (TypeScript). `gateway/` is the OAuth gateway (Go).
- `gateway/oauth.go` is a copy of the one in the other private MCP servers. Fix OAuth bugs in all copies.
- Fly secrets: `OAUTH_OWNER_PASSWORD`, `OAUTH_SIGNING_KEY`, `TRANSITOUS_USER_AGENT`.
- The repository must be public, because Transitous requires published code. Keep personal data out of it.

## Build, test, run
```bash
npx pnpm@10 test
npx pnpm@10 build
cd gateway && go test ./...
```

## Release
Deploy with `fly deploy` from this folder. Ask the user before any deploy or `fly secrets set`.

## Rules
- Transitous: non-commercial only, keep the User-Agent, the cache and the request limit.
- Answers stay short and ready to read aloud.

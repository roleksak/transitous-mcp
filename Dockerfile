# Stage 1: the OAuth gateway (Go, static binary).
FROM golang:1.27-alpine AS gateway
WORKDIR /src
COPY gateway/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /gateway .

# Stage 2: the TypeScript build.
# Node 22 is the validated production LTS.
FROM node:22-alpine AS build
WORKDIR /app
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN npx -y pnpm@10.0.0 install --frozen-lockfile
COPY tsconfig.json ./
COPY src ./src
RUN npx -y pnpm@10.0.0 build

# Stage 3: the Node MCP server plus the gateway binary.
FROM node:22-alpine
ENV NODE_ENV=production MCP_TRANSPORT=http PORT=8080
RUN apk add --no-cache bash
WORKDIR /app
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN npx -y pnpm@10.0.0 install --prod --frozen-lockfile
COPY --from=build /app/dist ./dist
COPY entrypoint.sh ./
COPY --from=gateway /gateway /usr/local/bin/gateway
USER node
EXPOSE 8080
CMD ["/app/entrypoint.sh"]

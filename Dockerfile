FROM node:22-alpine

LABEL org.opencontainers.image.title="HekateKey MCP Server" \
      org.opencontainers.image.description="Official Model Context Protocol server for HekateKey AI Agent Auth, Delegation & Kill Switch" \
      org.opencontainers.image.url="https://hekatekey.dev" \
      org.opencontainers.image.source="https://github.com/hekatekey/hekatekey-mcp" \
      org.opencontainers.image.licenses="Apache-2.0" \
      io.modelcontextprotocol.server.name="io.github.hekatekey/hekatekey-mcp"

WORKDIR /app
COPY package.json LICENSE TRADEMARK.md README.md ./
COPY src ./src

RUN addgroup -S hekatekey && adduser -S -G hekatekey hekatekey \
    && chown -R hekatekey:hekatekey /app

USER hekatekey

ENTRYPOINT ["node", "/app/src/index.mjs"]

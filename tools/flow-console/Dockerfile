FROM node:24-bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 git ca-certificates ripgrep fd-find \
    && ln -s /usr/bin/fdfind /usr/local/bin/fd \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/pi
# The application stays owned by root, so the Pi process (and its shell) cannot rewrite the console
# server, its PTY bridge, or Pi itself. Only the example project and the state volume are writable.
COPY . .
RUN npm ci --ignore-scripts --no-audit --no-fund \
    && npm run hydrate:model-data \
    && npm --prefix tools/flow-console ci --omit=dev --ignore-scripts --no-audit --no-fund \
    && chown -R node:node /opt/pi/examples/flow-orders \
    && mkdir -p /home/node/pi-state \
    && chown node:node /home/node/pi-state

USER node
ENV PI_CONSOLE_HOST=0.0.0.0
ENV PI_CONSOLE_STATE=/home/node/pi-state
EXPOSE 4317
CMD ["node", "tools/flow-console/server.mjs"]

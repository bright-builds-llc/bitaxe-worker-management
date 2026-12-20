FROM oven/bun:1.4.2 AS assets
WORKDIR /build
COPY package.json bun.lock ./
RUN bun install --frozen-lockfile
COPY web ./web
COPY vite.config.ts ./
ARG BUILD_REVISION=Unavailable
ARG BUILD_TIME
RUN bun --bun vite build

FROM oven/bun:1.4.2 AS service
WORKDIR /app
COPY package.json bun.lock ./
RUN bun install --production --frozen-lockfile && mkdir -p /data && chown bun:bun /data
COPY src ./src
COPY --from=assets /build/dist ./dist
ENV BIND_ADDRESS=0.0.0.0 PORT=8787 DB_PATH=/data/management.sqlite
USER bun
EXPOSE 8787
CMD ["bun","src/main.ts"]

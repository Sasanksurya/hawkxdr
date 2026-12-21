# syntax=docker/dockerfile:1
FROM node:22-bookworm-slim AS builder
WORKDIR /app
COPY package.json package-lock.json .npmrc ./
# No package may run a script of its own while being installed.
RUN npm ci --ignore-scripts --no-audit
COPY index.html tsconfig.json vite.config.ts ./
COPY src ./src
ARG VITE_IDLE_TIMEOUT_MINUTES=15
ENV VITE_IDLE_TIMEOUT_MINUTES=$VITE_IDLE_TIMEOUT_MINUTES
RUN npm run build

# The official image, run as its `nginx` user (uid 101). It starts as root by default, so
# nginx.main.conf moves everything it writes to /tmp, and its start-up scripts are not run.
FROM nginx:1.31.0-trixie
COPY nginx.main.conf /etc/nginx/nginx.conf
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=builder /app/dist /usr/share/nginx/html
USER 101
EXPOSE 8080
ENTRYPOINT []
CMD ["nginx", "-g", "daemon off;"]
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD ["curl", "-fsS", "-o", "/dev/null", "http://127.0.0.1:8080/"]

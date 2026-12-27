# Multi-stage production Dockerfile for Q-Shield Enterprise frontend + Nginx reverse proxy
# Build context must be repository root so infra/nginx/nginx.conf stays the single source of truth.
FROM node:20-alpine AS builder

WORKDIR /src

COPY frontend/package.json ./
RUN if [ -f frontend/package-lock.json ]; then cp frontend/package-lock.json ./ && npm ci; else npm install --no-audit --no-fund; fi

COPY frontend/tsconfig.json frontend/tsconfig.node.json frontend/vite.config.ts frontend/index.html ./
COPY frontend/src ./src

ARG VITE_API_BASE_URL=/api/v1
ENV VITE_API_BASE_URL=${VITE_API_BASE_URL}

RUN npm run typecheck && npm run build

FROM nginxinc/nginx-unprivileged:1.27-alpine AS runtime

COPY --from=builder /src/dist /usr/share/nginx/html
COPY infra/nginx/nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/nginx-health"]
